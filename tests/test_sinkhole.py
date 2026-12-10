"""The gateway's sinkhole (lab/images/gateway/sinkhole.py): plain capture and TLS termination."""

from __future__ import annotations

import asyncio
import importlib.util
import shutil
import ssl
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

SINKHOLE = Path(__file__).parents[1] / "lab" / "images" / "gateway" / "sinkhole.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pyre_sinkhole", SINKHOLE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sinkhole = _load()


@pytest.fixture(scope="module")
def tls_ctx(tmp_path_factory: pytest.TempPathFactory) -> ssl.SSLContext:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is needed to make a test certificate")
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=pyre-sinkhole", "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem")],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return sinkhole.make_tls_context(str(d / "c.pem"), str(d / "k.pem"))  # type: ignore[no-any-return]


async def _serve_once(tls_ctx: ssl.SSLContext | None, client) -> dict[str, object]:  # type: ignore[no-untyped-def]
    got: asyncio.Future[dict[str, object]] = asyncio.get_running_loop().create_future()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            got.set_result(await sinkhole.capture(reader, writer, tls_ctx))
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        await client(port)
        return await asyncio.wait_for(got, 10)


def test_plain_request_is_captured_as_before(tls_ctx: ssl.SSLContext) -> None:
    async def client(port: int) -> None:
        _r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"POST /up HTTP/1.0\r\n\r\nsecret")
        await w.drain()
        w.close()

    got = asyncio.run(_serve_once(tls_ctx, client))
    assert got == {"payload": b"POST /up HTTP/1.0\r\n\r\nsecret", "tls": None, "sni": None}


def test_client_that_does_not_verify_shows_its_request_in_clear(tls_ctx: ssl.SSLContext) -> None:
    async def client(port: int) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _r, w = await asyncio.open_connection(
            "127.0.0.1", port, ssl=ctx, server_hostname="loot.example.net"
        )
        w.write(b"POST /up HTTP/1.0\r\n\r\nPYRE-HT-1")
        await w.drain()
        w.close()

    got = asyncio.run(_serve_once(tls_ctx, client))
    assert got["tls"] == "terminated" and got["sni"] == "loot.example.net"
    assert got["payload"] == b"POST /up HTTP/1.0\r\n\r\nPYRE-HT-1"


def test_client_that_verifies_gives_up_and_the_hello_is_kept(tls_ctx: ssl.SSLContext) -> None:
    async def client(port: int) -> None:
        with pytest.raises(ssl.SSLError):
            await asyncio.open_connection(
                "127.0.0.1",
                port,
                ssl=ssl.create_default_context(),
                server_hostname="loot.example.net",
            )

    got = asyncio.run(_serve_once(tls_ctx, client))
    assert got["tls"] == "failed" and got["sni"] == "loot.example.net"
    payload = got["payload"]
    assert isinstance(payload, bytes) and sinkhole.looks_like_client_hello(payload)


def test_without_a_certificate_tls_is_logged_raw() -> None:
    async def client(port: int) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with pytest.raises((ssl.SSLError, OSError, asyncio.TimeoutError)):
            await asyncio.wait_for(
                asyncio.open_connection(
                    "127.0.0.1", port, ssl=ctx, server_hostname="x.example.net"
                ),
                4,
            )

    got = asyncio.run(_serve_once(None, client))
    payload = got["payload"]
    assert got["tls"] is None and isinstance(payload, bytes)
    assert sinkhole.looks_like_client_hello(payload)
