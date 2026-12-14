"""`gateway_metrics_token` protects /metrics whether it is stored as a plain setting or as a secret.

It is declared plain, but nothing stops an operator storing a password with `arc settings set ... --secret`. The
handler used to read it masked, so a secret token became the placeholder "********": the real token was refused,
and `Authorization: Bearer ********` was let in."""

import asyncio
import secrets as stdlib_secrets
from pathlib import Path

import pytest
from arc.settings import REDACTED, SettingsManager
from gateway import METRICS_TOKEN_KEY, GatewayProvider

TOKEN = "s3cr3t-metrics-token"


class FakeKernel:
    def __init__(self, settings: SettingsManager, root: Path):
        self.settings = settings
        self.capabilities = {}
        self.project_root = root

    def has(self, name):
        return False

    def get(self, name):
        raise KeyError(name)


def make_settings(root: Path) -> SettingsManager:
    arc_dir = root / ".arc"
    arc_dir.mkdir()
    (arc_dir / "arc.toml").write_text('[project]\nname = "t"\n[secrets]\nprovider = "local_file"\n')
    (arc_dir / "arc.mkey").write_text(stdlib_secrets.token_hex(32))
    settings = SettingsManager(arc_dir)
    settings.declare(METRICS_TOKEN_KEY, type=str, default="")
    return settings


async def get_metrics(gateway: GatewayProvider, authorization: str | None) -> int:
    headers = [(b"host", b"testserver")]
    if authorization is not None:
        headers.append((b"authorization", authorization.encode()))
    scope = {
        "type": "http", "method": "GET", "path": "/metrics", "raw_path": b"/metrics", "query_string": b"",
        "headers": headers, "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 80),
        "scheme": "http", "http_version": "1.1", "root_path": "",
    }
    sent: list[dict] = []
    done = asyncio.Event()
    asked = False

    async def receive():
        nonlocal asked
        if not asked:
            asked = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await done.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body"):
            done.set()

    async with asyncio.timeout(10):
        await gateway(scope, receive, send)
    return next(m for m in sent if m["type"] == "http.response.start")["status"]


@pytest.mark.parametrize("as_secret", [False, True], ids=["stored-plain", "stored-as-secret"])
async def test_only_the_real_token_opens_metrics(tmp_path, as_secret):
    settings = make_settings(tmp_path)
    settings.set(METRICS_TOKEN_KEY, TOKEN, secret=as_secret)
    gateway = GatewayProvider(FakeKernel(settings, tmp_path), rate_limit_enabled=False, access_log="off")

    assert await get_metrics(gateway, f"Bearer {TOKEN}") == 200
    assert await get_metrics(gateway, f"Bearer {REDACTED}") == 401
    assert await get_metrics(gateway, None) == 401


async def test_with_no_token_metrics_stays_open(tmp_path):
    settings = make_settings(tmp_path)
    gateway = GatewayProvider(FakeKernel(settings, tmp_path), rate_limit_enabled=False, access_log="off")
    assert await get_metrics(gateway, None) == 200
