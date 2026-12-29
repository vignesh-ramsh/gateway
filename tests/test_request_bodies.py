"""A request body that does not arrive whole is never handed to a handler: not when the client goes away in the middle, and
not when it stops sending."""

import asyncio
import logging

import pytest
from gateway.request import BodyStream, ClientDisconnected, HTTPError, read_body
from gateway_fakes import Kernel, make_gateway

FIRST = {"type": "http.request", "body": b'{"amount": 1', "more_body": True}
LAST = {"type": "http.request", "body": b"00}", "more_body": False}
GONE = {"type": "http.disconnect"}


def client(*messages, leaves_after=None):
    """A `receive` that hands over these messages and then stays silent, until the client leaves (default: never)."""
    left = list(messages)

    async def receive():
        if not left:
            await asyncio.sleep(leaves_after or 3600)
            return GONE
        return left.pop(0)

    return receive


async def test_a_whole_body_is_read():
    assert await read_body(client(FIRST, LAST), max_bytes=100, idle_timeout=1) == b'{"amount": 100}'
    assert await read_body(client({"type": "http.request"})) == b""


@pytest.mark.parametrize("messages", [[GONE], [FIRST, GONE], [FIRST, FIRST, GONE]])
async def test_a_client_that_goes_away_leaves_no_body(messages):
    with pytest.raises(ClientDisconnected):
        await read_body(client(*messages), max_bytes=1000)
    with pytest.raises(ClientDisconnected):  # over the limit as well: still nobody to answer
        await read_body(client(*messages), max_bytes=1)


async def test_a_client_that_stops_sending_is_given_up_on():
    with pytest.raises(HTTPError) as slow:
        await read_body(client(FIRST), idle_timeout=0.02)
    assert slow.value.status_code == 408
    with pytest.raises(HTTPError) as big:
        await read_body(client(FIRST), max_bytes=1, idle_timeout=0.02)
    assert big.value.status_code == 413


async def test_the_limit_is_for_silence_not_for_the_whole_body():
    pieces = [b"a", b"b", b"c", b"d"]

    async def receive():
        await asyncio.sleep(0.05)
        body = pieces.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(pieces)}

    assert await read_body(receive, idle_timeout=0.15) == b"abcd"


@pytest.mark.parametrize("limit", [None, 0, -5])
async def test_no_limit_waits(limit):
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(read_body(client(FIRST), idle_timeout=limit), 0.05)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(BodyStream(client(FIRST), max_bytes=None, idle_timeout=limit).read_all(), 0.05)


async def send(gateway, *messages):
    sent = []

    async def keep(message):
        sent.append(message)

    scope = {
        "type": "http", "method": "POST", "path": "/pay", "raw_path": b"/pay", "query_string": b"", "scheme": "http",
        "headers": [(b"content-length", b"100")], "client": ("127.0.0.1", 5000), "server": ("127.0.0.1", 80), "root_path": "",
    }  # fmt: skip
    await asyncio.wait_for(gateway(scope, client(*messages, leaves_after=0.3), keep), 5)
    return [message["status"] for message in sent if message["type"] == "http.response.start"]


@pytest.fixture
def paid():
    return []


def gateway_that_pays(paid, **settings):
    async def pay(request):
        paid.append(request.body)
        return {}

    gateway = make_gateway(kernel=Kernel(settings=settings))
    gateway.add_route("POST", "/pay", pay)
    return gateway


async def test_the_handler_does_not_run_for_a_client_that_left(paid, caplog):
    caplog.set_level(logging.INFO)
    gateway = gateway_that_pays(paid)
    assert await send(gateway, FIRST, GONE) == [] and paid == []
    assert gateway._body_budget.in_flight == 0
    assert "client disconnected while sending POST /pay" in caplog.text
    assert not [record for record in caplog.records if record.levelno >= logging.WARNING]  # nothing went wrong here
    assert await send(gateway, FIRST, LAST) == [200] and paid == [b'{"amount": 100}']


async def test_the_handler_does_not_run_for_a_client_that_stopped_sending(paid):
    gateway = gateway_that_pays(paid, gateway_body_idle_timeout_seconds=0.02)
    gateway_left = asyncio.create_task(send(gateway, FIRST, GONE))
    assert await send(gateway, FIRST, FIRST) == [408] and paid == []
    assert await gateway_left == []
