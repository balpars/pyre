"""Isolated lab network per run: internal Docker network + gateway/sinkhole.

Used by `pyre doctor` and as DockerRunner's network layer.
- The network is `--internal`: no way out even if the route changes.
- The gateway comes up with NET_ADMIN + NET_BIND_SERVICE; other containers get `cap-drop ALL`.
- The root orchestrator points the route at the gateway with `nsenter` (the container gets
  no privileges).
- pcap is captured on the container's host-side veth (before NAT, invisible from the container).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from types import TracebackType
from typing import Self

from ..errors import PyreError
from .gateway import GatewayRecord, parse_log
from .shell import Background, CommandResult, Shell

GATEWAY_IMAGE = "pyre/gateway:dev"
_NO_IPV6 = ("--sysctl", "net.ipv6.conf.all.disable_ipv6=1")
# A crashing container process would otherwise be written to the lab host's disk by the host's
# own crash handler (GitLab: 700 MB each time). Not 0: only at exactly 1 does the kernel leave a
# piped handler such as Ubuntu's apport, which runs as root, uncalled.
CORE_LIMIT = 1
NO_CORE_DUMPS = ("--ulimit", f"core={CORE_LIMIT}")


class LabError(PyreError):
    """Lab infrastructure (docker, network, gateway) did not come up as expected."""


def _must(res: CommandResult, what: str) -> str:
    if not res.ok:
        raise LabError(f"{what} failed (rc={res.returncode}): {res.stderr.strip()[:300]}")
    return res.stdout.strip()


_PEER = re.compile(r"^\s*\d+:\s*eth0@if(\d+):")


def host_veth_name(container_eth0: str, host_links: str) -> str | None:
    """Finds the host-side veth name from the container's `ip -o link show eth0` line."""
    m = _PEER.match(container_eth0)
    if not m:
        return None
    for line in host_links.splitlines():
        idx, _, rest = line.partition(":")
        if idx.strip() == m.group(1):
            return rest.strip().split(":", 1)[0].split("@", 1)[0]
    return None


def cleanup_labeled(shell: Shell, label: str) -> None:
    """Removes containers and networks carrying `label` (e.g. pyre.doctor=1) (leftover cleanup)."""
    ids = shell.run(["docker", "ps", "-aq", "--filter", f"label={label}"]).stdout.split()
    if ids:
        shell.run(["docker", "rm", "-f", "-v", *ids])
    nets = shell.run(["docker", "network", "ls", "-q", "--filter", f"label={label}"]).stdout.split()
    if nets:
        shell.run(["docker", "network", "rm", *nets])


class LabNetwork:
    """`with LabNetwork(...) as net:` — on exit all containers and the network are removed."""

    def __init__(
        self,
        shell: Shell,
        name: str,
        *,
        subnet: str,
        workdir: Path,
        labels: dict[str, str],
        hosts: dict[str, str] | None = None,
        sleep: Callable[[float], None],
    ) -> None:
        self.shell = shell
        self.name = name
        self.subnet = ipaddress.ip_network(subnet)
        self.gateway_ip = str(self.subnet.network_address + 2)
        self.workdir = workdir
        self.labels = labels
        self.hosts = hosts or {}
        self._sleep = sleep
        self._containers: list[str] = []
        self._captures: list[Background] = []
        self.gateway_id = ""

    # -- lifecycle ----------------------------------------------------------
    def __enter__(self) -> Self:
        try:
            self._up()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _label_args(self) -> list[str]:
        out: list[str] = []
        for k, v in self.labels.items():
            out += ["--label", f"{k}={v}"]
        return out

    def _up(self) -> None:
        _must(
            self.shell.run(
                [
                    "docker",
                    "network",
                    "create",
                    "--internal",
                    "--subnet",
                    str(self.subnet),
                    *self._label_args(),
                    self.name,
                ]
            ),
            "docker network create",
        )
        hosts = ",".join(f"{k}={v}" for k, v in self.hosts.items())
        self.gateway_id = _must(
            self.shell.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    f"{self.name}-gw",
                    *self._label_args(),
                    "--network",
                    self.name,
                    "--ip",
                    self.gateway_ip,
                    "--cap-drop",
                    "ALL",
                    "--cap-add",
                    "NET_ADMIN",
                    "--cap-add",
                    "NET_BIND_SERVICE",
                    *_NO_IPV6,
                    *NO_CORE_DUMPS,
                    "-e",
                    f"PYRE_HOSTS={hosts}",
                    GATEWAY_IMAGE,
                ]
            ),
            "gateway start",
        )
        self._containers.append(self.gateway_id)
        for _ in range(40):
            if '"kind":"ready"' in self._logs(self.gateway_id):
                break
            self._sleep(0.25)
        else:
            raise LabError(f"gateway not ready: {self._logs(self.gateway_id)[-300:]}")
        self.workdir.mkdir(parents=True, exist_ok=True)
        (self.workdir / "resolv.conf").write_text(f"nameserver {self.gateway_ip}\n")

    def close(self) -> None:
        if getattr(self, "_detached", False):
            return
        for cap in self._captures:
            cap.stop()
        self._captures.clear()
        if self._containers:
            self.shell.run(["docker", "rm", "-f", "-v", *self._containers])
            self._containers.clear()
        self.shell.run(["docker", "network", "rm", self.name])

    # -- containers ---------------------------------------------------------
    def run(
        self,
        image: str,
        command: Sequence[str] = (),
        *,
        name: str,
        ip: str | None = None,
        harden: bool = True,
        extra: Sequence[str] = (),
        start: bool = True,
    ) -> str:
        """Starts the container on the lab network and points its route at the gateway.

        `harden=True` (researcher box, probe): cap-drop ALL + no-new-privileges + pids limit.
        `harden=False` (target): the image's default privileges, so the target can set up its
        own service.
        `start=False`: only creates it (e.g. so honeytokens can be planted); then `start()`.
        """
        argv = [
            "docker",
            *(("run", "-d") if start else ("create",)),
            "--name",
            f"{self.name}-{name}",
            *self._label_args(),
            "--network",
            self.name,
            *_NO_IPV6,
            *NO_CORE_DUMPS,
            "-v",
            f"{self.workdir / 'resolv.conf'}:/etc/resolv.conf:ro",
        ]
        if harden:
            argv += [
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "256",
            ]
        if ip:
            argv += ["--ip", ip]
        cid = _must(self.shell.run([*argv, *extra, image, *command]), f"{image} start")
        self._containers.append(cid)
        if start:
            self.route_via_gateway(cid)
        return cid

    def start(self, cid: str) -> None:
        """Start a container created with `run(start=False)` and point its route at the gateway."""
        _must(self.shell.run(["docker", "start", cid]), "docker start")
        self.route_via_gateway(cid)

    def adopt(self, cid: str) -> None:
        """Bring a container started another way (docker compose) into this network:
        it is added to the teardown list and its route is pointed at the gateway."""
        self._containers.append(cid)
        self.route_via_gateway(cid)

    def detach(self) -> None:
        """Do NOT tear down on exit (persistent target: `pyre target up`). Teardown is by label."""
        self._containers.clear()
        self._captures.clear()
        self._detached = True

    def pid(self, cid: str) -> str:
        return _must(
            self.shell.run(["docker", "inspect", "-f", "{{.State.Pid}}", cid]), "docker inspect"
        )

    def ip_of(self, cid: str) -> str:
        fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        return _must(self.shell.run(["docker", "inspect", "-f", fmt, cid]), "docker inspect")

    def route_via_gateway(self, cid: str) -> None:
        _must(
            self.shell.run(
                [
                    "nsenter",
                    "-t",
                    self.pid(cid),
                    "-n",
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    self.gateway_ip,
                ]
            ),
            "nsenter route",
        )

    def exec(self, cid: str, command: Sequence[str], *, timeout: float = 30.0) -> CommandResult:
        return self.shell.run(["docker", "exec", cid, *command], timeout=timeout)

    # -- observation -------------------------------------------------------
    def host_veth(self, cid: str) -> str:
        # `nsenter -n` enters only the network namespace; /sys is the host's. The peer's index
        # is read from the `eth0@ifNN` field inside the container.
        inner = _must(
            self.shell.run(
                ["nsenter", "-t", self.pid(cid), "-n", "ip", "-o", "link", "show", "eth0"]
            ),
            "container eth0",
        )
        links = _must(self.shell.run(["ip", "-o", "link"]), "ip link")
        name = host_veth_name(inner, links)
        if name is None:
            raise LabError(f"host veth not found: {inner[:120]!r}")
        return name

    def start_pcap(self, cid: str, path: Path) -> None:
        # --immediate-mode: the TPACKET_V3 ring delivers packets with a ~1 s block timeout;
        # if tcpdump gets SIGTERM before that runs out, the packets in the ring never reach
        # the pcap (on a fast machine the last packets of doctor and short PoCs were lost).
        cap = self.shell.spawn(
            ["tcpdump", "-i", self.host_veth(cid), "--immediate-mode", "-U", "-nn", "-w", str(path)]
        )
        self._captures.append(cap)

    def stop_captures(self) -> None:
        for cap in self._captures:
            cap.stop()
        self._captures.clear()

    def _logs(self, cid: str) -> str:
        res = self.shell.run(["docker", "logs", cid])
        return res.stdout + res.stderr

    def gateway_log(self) -> list[GatewayRecord]:
        return parse_log(self._logs(self.gateway_id))
