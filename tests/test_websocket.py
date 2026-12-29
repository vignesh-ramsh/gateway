"""WebSocket routes: who may connect, how long they may stay, and messages sent to everybody on a channel. The same with a
real sign-in and a real Redis is in tests/live/websockets.py."""

import asyncio

import gateway
import pytest
from gateway import websocket
from gateway.websocket import MAINTENANCE, POLICY_VIOLATION, RATE_LIMITED, TRY_AGAIN_LATER, WebSocketDisconnect
from gateway_fakes import Kernel, Socket, make_gateway, person

PEOPLE = {"ann": person("ann", "Sales"), "bob": person("bob"), "root": person("root", "*")}


def app(*, roles=None, handler=None, **options):
    """A gateway with one route, /ws/{room}: it joins the channel named in the path and answers every message."""
    gateway = make_gateway(people=dict(PEOPLE), **options)

    async def echo(ws):
        await ws.accept()
        await ws.subscribe(ws.path_params["room"])
        await ws.send_json({"hello": getattr(ws.identity, "user_id", None)})
        async for message in ws.iter_json():
            await ws.send_json({"echo": message})

    gateway.add_ws_route("/ws/{room}", handler or echo, roles=roles)
    return gateway


async def settled():
    for _ in range(10):
        await asyncio.sleep(0)


# ---- who may connect


@pytest.mark.parametrize(
    ("roles", "cookie", "allowed"),
    [
        (None, None, False), (None, "expired", False), (None, "bob", True),
        (["Sales"], None, False), (["Sales"], "bob", False), (["Sales"], "ann", True), (["Sales"], "root", True),
        (["Guest"], None, True), (["Guest"], "bob", True),
    ],
)  # fmt: skip
async def test_only_the_roles_of_the_route_may_connect(roles, cookie, allowed):
    socket = Socket(app(roles=roles), "/ws/a", cookie=cookie)
    assert await socket.opened() == allowed
    if allowed:
        socket.leave()
        assert await socket.close_code() is None
    else:
        assert await socket.close_code() == POLICY_VIOLATION


@pytest.mark.parametrize(
    ("trusted", "origin", "allowed"),
    [
        ([], "http://testserver", True), ([], "https://evil.example", False), ([], "null", False), ([], None, True),
        (["https://app.example"], "http://testserver", True), (["*"], "https://evil.example", True),
        (["https://app.example"], "https://app.example", True), (["https://app.example"], "https://evil.example", False),
        (["https://app.example"], "https://app.example.evil.example", False), (["*"], "https://evil.example", True),
    ],
)  # fmt: skip
async def test_another_website_cannot_use_a_visitors_session(trusted, origin, allowed):
    socket = Socket(app(cors_origins=trusted), "/ws/a", cookie="ann", origin=origin)
    assert await socket.opened() == allowed
    socket.leave()
    assert await socket.close_code() == (None if allowed else POLICY_VIOLATION)


async def test_nobody_is_let_in_when_people_cannot_be_identified():
    gateway = app()
    gateway._kernel.capabilities["authn"].down = True
    assert await Socket(gateway, "/ws/a", cookie="ann").close_code() == POLICY_VIOLATION


async def test_an_unknown_address_and_maintenance_are_refused():
    socket = Socket(app(), "/nothing", cookie="ann")
    assert await socket.close_code() == 1000 and not socket.accepted
    kernel = Kernel(settings={"gateway_maintenance_mode": True})
    socket = Socket(app(kernel=kernel), "/ws/a", cookie="root")
    assert await socket.close_code() == MAINTENANCE and not socket.accepted


# ---- while it is open


async def test_messages_go_both_ways():
    socket = Socket(app(), "/ws/a", cookie="ann")
    assert await socket.read() == '{"hello":"ann"}'
    socket.send('{"n": 1}')
    assert await socket.read() == '{"echo":{"n":1}}'


async def test_too_many_messages_close_the_connection():
    gateway = app(rate_limit_enabled=True, rate_limit_requests=3)
    socket = Socket(gateway, "/ws/a", cookie="ann")
    for _ in range(5):
        socket.send("1")
    assert await socket.close_code() == RATE_LIMITED
    assert socket.received.qsize() == 1 + 3  # the greeting, and an answer to each message within the limit


async def test_too_many_connections_are_refused_and_others_are_not_affected():
    gateway = app(rate_limit_enabled=True, rate_limit_requests=2)
    sockets = [Socket(gateway, "/ws/a", cookie="ann") for _ in range(3)]
    assert [await socket.opened() for socket in sockets] == [True, True, False]
    assert await sockets[2].close_code() == RATE_LIMITED
    assert await Socket(gateway, "/ws/a", cookie="bob").opened()


@pytest.mark.parametrize("lost", ["the session", "the role"])
@pytest.mark.parametrize("by", ["sending", "only listening"])
async def test_a_connection_ends_with_the_right_to_it(monkeypatch, lost, by):
    monkeypatch.setattr(websocket, "IDENTITY_RECHECK_SECONDS", 0.05)
    gateway = app(roles=["Sales"])
    socket = Socket(gateway, "/ws/a", cookie="ann")
    await socket.read()
    people = gateway._kernel.capabilities["authn"].people
    if lost == "the session":
        del people["ann"]
    else:
        people["ann"] = person("ann")
    await asyncio.sleep(0.06)
    if by == "sending":
        socket.send("1")
    else:
        await gateway.broadcast("a", "for Sales only")
        await settled()
        socket.leave()
    assert await socket.close_code() == POLICY_VIOLATION
    assert socket.received.empty()


async def test_a_database_that_is_down_for_a_moment_does_not_close_connections(monkeypatch):
    monkeypatch.setattr(websocket, "IDENTITY_RECHECK_SECONDS", 0.02)
    gateway = app()
    socket = Socket(gateway, "/ws/a", cookie="ann")
    await socket.read()
    gateway._kernel.capabilities["authn"].down = True
    await asyncio.sleep(0.03)
    socket.send("1")
    assert await socket.read() == '{"echo":1}'


async def test_an_error_in_the_handler_closes_with_1011_and_says_nothing():
    async def broken(ws):
        await ws.accept()
        raise RuntimeError("the pump is broken")

    socket = Socket(app(handler=broken), "/ws/a", cookie="ann")
    assert await socket.close_code() == 1011 and socket.received.empty()


async def test_a_handler_can_see_the_client_leave():
    seen = []

    async def handler(ws):
        await ws.accept()
        try:
            await ws.receive_json()
        except WebSocketDisconnect as gone:
            seen.append(gone.code)

    socket = Socket(app(handler=handler), "/ws/a", cookie="ann")
    await socket.opened()
    socket.leave()
    assert await socket.close_code() is None and seen == [1001]


# ---- channels


async def test_a_message_reaches_everybody_on_the_channel_and_nobody_else():
    gateway = app()
    ann, bob, other = (Socket(gateway, f"/ws/{room}", cookie=who) for room, who in (("a", "ann"), ("a", "bob"), ("b", "bob")))
    for socket in (ann, bob, other):
        await socket.read()
    for i in range(3):
        await gateway.broadcast("a", {"n": i})
    for socket in (ann, bob):
        assert [await socket.read() for _ in range(3)] == ['{"n":0}', '{"n":1}', '{"n":2}']
    await settled()
    assert other.received.empty()


async def test_a_client_that_left_is_forgotten():
    gateway = app()
    socket = Socket(gateway, "/ws/a", cookie="ann")
    await socket.read()
    assert len(gateway._ws_channels["a"]) == 1
    socket.leave()
    await socket.close_code()
    assert gateway._ws_channels == {}
    await gateway.broadcast("a", 1)


async def test_a_client_that_stops_reading_is_dropped_and_holds_nobody_up(monkeypatch):
    monkeypatch.setattr(gateway, "_WS_SLOW_CLOSE_TIMEOUT_SECONDS", 0.1)

    async def listen(ws):
        await ws.accept()
        await ws.subscribe("a")
        async for _ in ws.iter_json():
            pass

    app_ = app(handler=listen)
    slow, quick = Socket(app_, "/ws/a", cookie="ann", reads=False), Socket(app_, "/ws/a", cookie="bob")
    await slow.opened(), await quick.opened()
    await settled()
    count = websocket.OUTBOX_MAX_MESSAGES + 20
    for i in range(count):
        await asyncio.wait_for(app_.broadcast("a", i), 1)
    assert [await quick.read() for _ in range(count)] == [str(i) for i in range(count)]
    await settled()
    assert slow.closed == TRY_AGAIN_LATER and app_._ws_slow_clients_closed_total == 1
    assert len(app_._ws_channels["a"]) == 1


async def test_a_message_still_reaches_this_process_when_redis_does_not_answer():
    class Redix:
        async def publish(self, channel, message):
            raise ConnectionError("Redis is down")

        async def subscribe(self, channel):
            raise ConnectionError("Redis is down")

    gateway = app(kernel=Kernel(redix=Redix()))
    socket = Socket(gateway, "/ws/a", cookie="ann")
    await socket.read()
    await gateway.broadcast("a", "hello")
    assert await socket.read() == '"hello"'
    socket.leave()
    await socket.close_code()
    assert gateway._ws_redix_tasks == {}
