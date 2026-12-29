"""Just enough around a GatewayProvider to talk to it over HTTP and WebSocket, without a server, a database or Redis."""

import asyncio
from types import SimpleNamespace

import httpx
from gateway import GatewayProvider


def person(name, *roles):
    return SimpleNamespace(user_id=name, username=name, email=f"{name}@example.com", roles=list(roles))


class Authn:
    """`people` maps the value of the arc_session cookie to who that is."""

    def __init__(self, people):
        self.people = people
        self.down = False

    async def resolve_identity(self, scope):
        if self.down:
            raise ConnectionError("the database does not answer")
        cookies = dict(scope["headers"]).get(b"cookie", b"").decode()
        return self.people.get(cookies.removeprefix("arc_session="))


class Settings:
    def __init__(self, values, secrets):
        self.values, self.secrets = values, secrets

    def get(self, key, *args, **kwargs):
        return self.values.get(key)

    def secret_values_for_redaction(self):
        return list(self.secrets)


class Kernel:
    def __init__(self, *, settings=None, secrets=(), project_root=None, **capabilities):
        self.settings = Settings(settings or {}, secrets)
        self.project_root = project_root
        self.capabilities = capabilities

    def has(self, name):
        return name in self.capabilities

    def get(self, name):
        return self.capabilities[name]


def make_gateway(*, kernel=None, people=None, **options):
    kernel = kernel or Kernel()
    if people is not None:
        kernel.capabilities["authn"] = Authn(people)
    return GatewayProvider(kernel, **{"rate_limit_enabled": False, "access_log": "off", **options})


async def request(app, method, path, *, cookie=None, **options):
    headers = {**options.pop("headers", {}), **({"cookie": f"arc_session={cookie}"} if cookie else {})}
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        return await client.request(method, path, headers=headers, **options)


class Socket:
    """The browser's end of one WebSocket. `reads=False` is a client that has stopped reading."""

    def __init__(self, app, path, *, cookie=None, origin=None, reads=True, headers=None):
        headers = [(b"host", b"testserver"), *((k.lower().encode(), v.encode()) for k, v in (headers or {}).items())]
        if cookie:
            headers.append((b"cookie", f"arc_session={cookie}".encode()))
        if origin:
            headers.append((b"origin", origin.encode()))
        self.accepted = False
        self.closed = None
        self.received = asyncio.Queue()
        self._to_server = asyncio.Queue()
        self._to_server.put_nowait({"type": "websocket.connect"})
        self._changed = asyncio.Event()
        self.reading = asyncio.Event()
        if reads:
            self.reading.set()
        scope = {
            "type": "websocket", "path": path, "raw_path": path.encode(), "query_string": b"", "headers": headers,
            "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 80), "scheme": "ws", "root_path": "", "subprotocols": [],
        }  # fmt: skip
        self.server = asyncio.create_task(app(scope, self._to_server.get, self._from_server))

    async def _from_server(self, message):
        assert self.closed is None, f"sent after the close: {message}"
        if message["type"] == "websocket.accept":
            self.accepted = True
        elif message["type"] == "websocket.close":
            self.closed = message["code"]
        else:
            await self.reading.wait()
            self.received.put_nowait(message.get("text", message.get("bytes")))
        self._changed.set()

    async def opened(self):
        """Wait until the server has accepted or refused; whether it accepted."""
        await asyncio.wait_for(self._changed.wait(), 5)
        return self.accepted

    def send(self, text):
        self._to_server.put_nowait({"type": "websocket.receive", "text": text})

    def leave(self):
        self._to_server.put_nowait({"type": "websocket.disconnect", "code": 1001})

    async def read(self, timeout=5):
        return await asyncio.wait_for(self.received.get(), timeout)

    async def close_code(self):
        """Wait for the server to be done with this connection; the code it closed with (None: the client left)."""
        await asyncio.wait_for(asyncio.shield(self.server), 5)
        return self.closed
