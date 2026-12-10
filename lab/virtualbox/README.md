# pyre-lab — VirtualBox (Windows host)

The main development lab. Real detonation runs only in this VM.

| Setting | Value |
| --- | --- |
| VM | `pyre-lab` (`C:\VMs\pyre-lab`), Ubuntu Server 24.04.5, kernel 6.8 (has BTF) |
| Resources | **2 vCPU** (see NEM), 16 GB RAM, 100 GB disk, BIOS firmware |
| Network | NAT, `127.0.0.1:2223 → 22` (Kali and "Ubuntu Serv" use 2222) |
| Isolation | No Guest Additions, no shared folder, clipboard and drag-and-drop off |
| Access | `ssh pyre-lab` (`~/.ssh/config`; key `~/.ssh/pyre_lab`, host key pinned in `~/.ssh/known_hosts_pyre_lab`); the `pyre` user has NOPASSWD sudo |

## Snapshots

| Name | Contents |
| --- | --- |
| `clean-base` | Clean OS + openssh + updated packages; no Docker/Tetragon |
| `m0b-lab-ready` | After `bootstrap.sh`: rootful docker-ce, Tetragon v1.8.0 + `pyre-connect`, `pyre/gateway:dev`, pre-pulled images |

Rollback (with the VM off): `VBoxManage snapshot pyre-lab restore m0b-lab-ready`.

## Setup / update

```bash
bash lab/sync.sh                     # from Windows: working tree → ~/pyre, venv + pip install
ssh pyre-lab 'cd ~/pyre && sudo bash lab/bootstrap.sh'          # idempotent
ssh pyre-lab 'cd ~/pyre && sudo PYTHONDONTWRITEBYTECODE=1 .venv/bin/pyre doctor'
```

## Known issue: VirtualBox under Hyper-V (NEM, "snail mode")

Because the Windows hypervisor is on (`HypervisorPresent=True`), VirtualBox cannot use VT-x directly and runs through the Hyper-V API (NEM); the log shows `NEM: NEMR3Init: Snail execution mode is active!`. On this host the VBS services (Memory Integrity, Credential Guard) are **not running**; the hypervisor is loaded for some other Windows feature.

Measured (2026-11-13, i5-11400F 6C/12T, VirtualBox 7.2.4):

- 6 vCPU: the Ubuntu installer got stuck in a soft lockup; on the installed system, 128–230 s soft lockups under Docker load, SSH timeouts.
- 2 vCPU: installation was fine. But even with the guest idle (`swapper/0`), the whole VM **freezes for 5–8 minutes** (`VMMDev: Guest seems to be unresponsive. Last heartbeat received 518 seconds ago`, `TM: Giving up catch-up attempt`). Host load is ~30% meanwhile.
- `pyre doctor` takes ~14 s without a freeze (the target image answers HTTP in 2.1 s); if it hits a freeze, 220–520 s.

Result: 15/15 checks passed cleanly once; but with this setup, a "10/10 runs" bar cannot be met reliably.

Options (a host decision, the user's to make):

1. **Turn off the Windows hypervisor** (admin: `bcdedit /set hypervisorlaunchtype off` + reboot; to undo: `... auto`). VirtualBox runs with native VT-x. WSL2, Windows Sandbox and emulators that use WHPX stop working.
2. **Move the lab to Hyper-V** (Windows 11 Pro; enable the Hyper-V role + reboot). Snapshot → `Checkpoint-VM`/`Restore-VMCheckpoint`.
3. Stay on VirtualBox and tolerate the freezes: not recommended.
