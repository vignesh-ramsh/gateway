"""WebSockets with a real sign-in, a real Redis, and a second process that sends to the same channel."""

import asyncio
import secrets
import sys
from pathlib import Path

import arc
from arc.testing import http_client, opened, run_checks

sys.path.insert(0, str(Path(__file__).parents[1]))
from gateway_fakes import Socket  # noqa: E402

POLICY_VIOLATION = 1008
CHANNEL = "news"


async def listen(ws):
    await ws.accept()
    await ws.subscribe(CHANNEL)
    await ws.send_json("ready")
    async for message in ws.iter_json():
        await ws.send_json({"echo": message})


async def sign_in(name):
    password = "Corr3ct-horse-" + secrets.token_hex(6)
    user = {"username": name, "email": f"{name}@example.com", "status": "Active", "has_roles": []}
    await arc.relay.save("_users", {**user, "password_hash": await arc.authn.hash_password(password)})
    async with http_client() as client:
        response = await client.post("/login", json={"email": user["email"], "password": password})
        assert response.status_code == 200, response.text
        return client.cookies["arc_session"]


async def listening():
    """How many listeners Redis has on the channel."""
    return (await arc.redix._client_or_raise().pubsub_numsub(arc.redix.key_prefix + CHANNEL))[0][1]


async def nobody_listens():
    return not await listening()


async def until(true, timeout=8):
    async with asyncio.timeout(timeout):
        while not await true():
            await asyncio.sleep(0.02)


async def from_another_process(*messages):
    process = await asyncio.create_subprocess_exec(sys.executable, __file__, "send", *messages)
    assert await process.wait() == 0


async def main(check):
    from gateway import websocket

    websocket.IDENTITY_RECHECK_SECONDS = 0.2
    arc.gateway.add_ws_route("/ws/news", listen)

    refused = Socket(arc.gateway, "/ws/news", cookie="a" * 43)
    check("a made-up session is refused", await refused.close_code() == POLICY_VIOLATION and not refused.accepted, refused.closed)

    sockets = [Socket(arc.gateway, "/ws/news", cookie=await sign_in(name)) for name in ("ann", "bob")]
    got = [await socket.read() for socket in sockets]
    check("signed-in people connect with their session cookie", got == ['"ready"'] * 2, got)

    await until(listening)
    await from_another_process("one", "two")
    got = [[await socket.read() for _ in range(2)] for socket in sockets]
    check("what another process sends reaches both, in order, once", got == [['"one"', '"two"']] * 2, got)
    await arc.gateway.broadcast(CHANNEL, "own")
    got = [await socket.read() for socket in sockets]
    await asyncio.sleep(0.1)
    extra = [socket.received.qsize() for socket in sockets]
    check("what this process sends reaches both, once", (got, extra) == (['"own"'] * 2, [0, 0]), (got, extra))

    await arc.redix._client_or_raise().client_kill_filter(_type="pubsub")
    await until(nobody_listens)
    await until(listening)
    await from_another_process("after")
    got = [await socket.read() for socket in sockets]
    check("Redis drops the listener: it comes back by itself", got == ['"after"'] * 2, got)

    user = await arc.relay.get("_users", {"email": "ann@example.com"}, ["id"])
    await arc.authn.revoke_user_sessions(user["id"])
    await asyncio.sleep(0.3)
    await from_another_process("for signed-in people")
    got = [await sockets[1].read()]
    sockets[0].leave()  # what a browser answers to the close
    got += [await sockets[0].close_code(), sockets[0].received.qsize()]
    check("signed out: the connection closes and gets nothing more", got == ['"for signed-in people"', POLICY_VIOLATION, 0], got)

    sockets[1].leave()
    await sockets[1].close_code()
    await until(nobody_listens)
    check("the last one left: nothing listens to Redis any more", True)


async def send(messages):
    async with opened():
        for message in messages:
            await arc.gateway.broadcast(CHANNEL, message)


if sys.argv[1:2] == ["send"]:
    asyncio.run(send(sys.argv[2:]))
else:
    run_checks(main)
