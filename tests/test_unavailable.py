"""A request that fails because something the server depends on is unreachable (the database stopped, restarting
or frozen) is answered 503 with Retry-After, not 500, and a caller who could not be identified for that reason is
not told 401/403 (which a client reads as "signed out") but 503 too. The gateway knows nothing about PostgreSQL:
it reads `http_status`, `retry_after` and `http_detail` off the exception (pgdb marks its database-unreachable
errors with them)."""

import asyncio
import json

import pytest
from gateway import GatewayProvider
from gateway.request import HTTPError

import pgdb


class _Settings:
    def get(self, key, *args, **kwargs):
        return None


class FakeKernel:
    """Just enough kernel for GatewayProvider: no settings set, and optionally an authn capability."""

    def __init__(self, authn=None):
        self.settings = _Settings()
        self.capabilities = {}
        self.project_root = None
        self._authn = authn

    def has(self, name):
        return name == "authn" and self._authn is not None

    def get(self, name):
        if name == "authn" and self._authn is not None:
            return self._authn
        raise KeyError(name)


class Authn:
    def __init__(self, raises=None):
        self.raises = raises

    async def resolve_identity(self, scope):
        if self.raises is not None:
            raise self.raises
        return None


def database_down() -> ConnectionRefusedError:
    """What the pool raises when PostgreSQL refuses connections (it is stopped), marked the way pgdb marks it."""
    exc = ConnectionRefusedError(61, "Connect call failed ('127.0.0.1', 5432)")
    pgdb._mark_unavailable(exc)
    return exc


def require_signed_in(request):
    if getattr(request, "identity", None) is None:
        raise HTTPError(403, {"error": "forbidden"})


async def call(gateway: GatewayProvider, path: str = "/x") -> tuple[int, dict, dict]:
    scope = {
        "type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
        "headers": [(b"host", b"testserver")], "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 80),
        "scheme": "http", "http_version": "1.1", "root_path": "",
    }
    sent: list[dict] = []
    answered = asyncio.Event()
    body_read = False

    async def receive():
        # The body once; after that the client stays connected until the response is complete, as a real one does.
        nonlocal body_read
        if not body_read:
            body_read = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await answered.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body"):
            answered.set()

    async with asyncio.timeout(10):
        await gateway(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    headers = {k.decode().lower(): v.decode() for k, v in start.get("headers", [])}
    return start["status"], headers, json.loads(body or b"null")


def gateway_with(handler, *, authn=None, authorize=None) -> GatewayProvider:
    gateway = GatewayProvider(FakeKernel(authn), rate_limit_enabled=False, access_log="off")
    gateway.add_route("GET", "/x", handler, authorize=authorize)
    return gateway


async def test_a_handler_failing_because_the_database_is_down_gets_503_with_retry_after():
    async def handler(request):
        raise database_down()

    status, headers, body = await call(gateway_with(handler))
    assert status == 503
    assert headers["retry-after"] == str(pgdb.UNAVAILABLE_RETRY_AFTER_SECONDS)
    assert body.pop("request_id") == headers["x-request-id"]
    assert body == {"error": pgdb._UNAVAILABLE_DETAIL, "code": "unavailable"}


async def test_a_pool_that_is_full_still_says_busy():
    async def handler(request):
        raise pgdb.PoolExhausted("no database connection available within 10s")

    status, headers, body = await call(gateway_with(handler))
    assert (status, headers["retry-after"]) == (503, "2")
    assert (body["error"], body["code"]) == ("The server is busy. Try again shortly.", "unavailable")


async def test_any_other_error_is_still_a_500():
    async def handler(request):
        raise ConnectionRefusedError(61, "not marked: not the database")

    status, _, _ = await call(gateway_with(handler))
    assert status == 500


async def test_a_signed_in_caller_who_cannot_be_identified_while_the_database_is_down_gets_503_not_403():
    async def handler(request):  # as relay's whitelisted routes do: authorize first, inside the handler
        require_signed_in(request)
        return {"ok": True}

    gateway = gateway_with(handler, authn=Authn(raises=database_down()), authorize=require_signed_in)
    status, headers, body = await call(gateway)
    assert status == 503
    assert headers["retry-after"] == str(pgdb.UNAVAILABLE_RETRY_AFTER_SECONDS)


async def test_a_refusal_raised_by_the_handler_itself_is_also_503_while_identity_is_unavailable():
    async def handler(request):
        if request.identity is None:
            raise HTTPError(401, {"error": "sign in"})
        return {"ok": True}

    status, _, _ = await call(gateway_with(handler, authn=Authn(raises=database_down())))
    assert status == 503


async def test_a_public_route_is_still_served_anonymously_while_identity_is_unavailable():
    async def handler(request):
        return {"identity": request.identity}

    status, _, body = await call(gateway_with(handler, authn=Authn(raises=database_down())))
    assert (status, body) == (200, {"identity": None})


async def test_other_errors_keep_their_status_while_identity_is_unavailable():
    async def handler(request):
        raise HTTPError(404, {"error": "not found"})

    status, _, _ = await call(gateway_with(handler, authn=Authn(raises=database_down())))
    assert status == 404


@pytest.mark.parametrize("failure", [RuntimeError("a bug in authn"), ConnectionRefusedError(61, "not marked")])
async def test_an_identity_failure_that_is_not_unavailability_is_still_a_refusal(failure):
    async def handler(request):
        require_signed_in(request)
        return {"ok": True}

    status, _, _ = await call(gateway_with(handler, authn=Authn(raises=failure), authorize=require_signed_in))
    assert status == 403
