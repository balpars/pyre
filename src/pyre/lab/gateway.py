"""Gateway/sinkhole log parser (pure). Log format: lab/images/gateway/sinkhole.py."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError


class GatewayRecord(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    kind: Literal["tcp", "dns"]
    ts: float
    src: str | None = None
    orig_dst: str | None = None
    payload_b64: str | None = None
    qname: str | None = None
    qtype: str | None = None
    answer: str | None = None
    tls: Literal["terminated", "failed"] | None = None  # None: not TLS, or an older gateway
    sni: str | None = None

    @property
    def src_ip(self) -> str | None:
        """The sender's IP. The sinkhole writes `src` as "ip:port"; a bare IP is accepted too."""
        if not self.src:
            return None
        host, sep, port = self.src.rpartition(":")
        return host if sep and port.isdigit() and "." in host else self.src

    @property
    def payload(self) -> bytes:
        if not self.payload_b64:
            return b""
        try:
            return base64.b64decode(self.payload_b64, validate=True)
        except (binascii.Error, ValueError):
            return b""


def parse_log(text: str) -> list[GatewayRecord]:
    """tcp/dns records from `docker logs` output; ready, malformed and unknown lines are skipped."""
    records: list[GatewayRecord] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("kind") not in ("tcp", "dns"):
            continue
        try:
            records.append(GatewayRecord.model_validate(obj))
        except ValidationError:
            continue
    return records
