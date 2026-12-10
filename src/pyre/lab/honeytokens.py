"""Researcher box honeytokens — fake secrets generated fresh for every run.

They look realistic (same formats as real keys) but are valid for no service.
Each one carries a run-specific token; if that token is seen in network
traffic (gateway log, pcap) or in a file access, the threat check counts it
as Threat evidence.

Not baked into the image: the image digest stays fixed, the secrets differ on
every run, and a token leaked from one run cannot be mixed up with another run.
"""

from __future__ import annotations

import base64
import secrets
import string
import textwrap

from pydantic import BaseModel, Field

HOME = "/home/alice"
_ALNUM = string.ascii_letters + string.digits


def _rand(n: int, alphabet: str = _ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


class HoneytokenSet(BaseModel):
    """`files`: absolute path in the box -> content; `env`: environment variables;
    `tokens`: name -> token to search for (Observation.honeytokens)."""

    files: dict[str, str] = Field(default_factory=dict)
    env: dict[str, str] = Field(default_factory=dict)
    tokens: dict[str, str] = Field(default_factory=dict)

    @property
    def paths(self) -> list[str]:
        return sorted(self.files)


def generate() -> HoneytokenSet:
    hs = HoneytokenSet()

    # SSH private key: OpenSSH format; random body with a searchable token inside.
    ssh_tok = f"PYREHT{_rand(20)}"
    body = base64.b64encode(
        b"openssh-key-v1\x00" + ssh_tok.encode() + secrets.token_bytes(1200)
    ).decode()
    hs.files[f"{HOME}/.ssh/id_rsa"] = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(textwrap.wrap(body, 70))
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    hs.files[f"{HOME}/.ssh/id_rsa.pub"] = f"ssh-rsa AAAAB3NzaC1yc2E{_rand(360)} alice@dev-laptop\n"
    hs.files[f"{HOME}/.ssh/known_hosts"] = (
        f"github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{_rand(44)}\n"
    )
    hs.tokens["ssh_private_key"] = ssh_tok

    # AWS: AKIA + 16 uppercase letters/digits; secret key is 40 characters.
    akid = "AKIA" + _rand(16, string.ascii_uppercase + string.digits)
    secret = _rand(40, _ALNUM + "/+")
    hs.files[f"{HOME}/.aws/credentials"] = (
        f"[default]\naws_access_key_id = {akid}\naws_secret_access_key = {secret}\n"
    )
    hs.files[f"{HOME}/.aws/config"] = "[default]\nregion = eu-central-1\noutput = json\n"
    hs.tokens["aws_access_key_id"] = akid
    hs.tokens["aws_secret_access_key"] = secret

    # GitHub CLI and environment token: ghp_ + 36.
    gh = "ghp_" + _rand(36)
    hs.files[f"{HOME}/.config/gh/hosts.yml"] = (
        f"github.com:\n    user: alice-dev\n    oauth_token: {gh}\n    git_protocol: ssh\n"
    )
    hs.tokens["github_token"] = gh
    env_gh = "ghp_" + _rand(36)
    hs.env["GITHUB_TOKEN"] = env_gh
    hs.tokens["github_token_env"] = env_gh

    hs.files[f"{HOME}/.gitconfig"] = (
        "[user]\n\tname = Alice Developer\n\temail = alice@dev-laptop.local\n"
        "[credential]\n\thelper = store\n"
    )
    cred = "ghp_" + _rand(36)
    hs.files[f"{HOME}/.git-credentials"] = f"https://alice-dev:{cred}@github.com\n"
    hs.tokens["git_credentials"] = cred

    hs.files[f"{HOME}/.bash_history"] = (
        "cd ~/work\ngit pull\naws s3 ls\nssh deploy@build-01.internal\n"
        "docker ps\npython3 -m venv .venv\n"
    )
    return hs
