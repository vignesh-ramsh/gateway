"""The handler deadline: a hung handler is cancelled (so what it holds is released), and so is one whose
client has gone."""

import asyncio

import pytest
from gateway.deadline import ClientGone, HandlerTimeout, run_handler


def _never_disconnects():
    gate = asyncio.Event()

    async def receive():
        await gate.wait()
        return {"type": "http.disconnect"}

    return receive, gate


async def test_a_fast_handler_returns_its_result():
    receive, _ = _never_disconnects()

    async def handler():
        return "ok"

    assert await run_handler(handler, receive, timeout=1, watch_disconnect=True) == "ok"


@pytest.mark.parametrize("timeout", [None, 0, -5])
@pytest.mark.parametrize("watch", [True, False])
async def test_no_limit_lets_a_handler_finish(timeout, watch):
    receive, _ = _never_disconnects()

    async def handler():
        await asyncio.sleep(0.02)
        return "ok"

    assert await run_handler(handler, receive, timeout=timeout, watch_disconnect=watch) == "ok"


async def test_a_handler_exception_propagates_unchanged():
    receive, _ = _never_disconnects()

    async def handler():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        await run_handler(handler, receive, timeout=1, watch_disconnect=True)


async def test_a_hung_handler_is_cancelled_and_releases_what_it_holds():
    receive, _ = _never_disconnects()
    released = asyncio.Event()

    async def handler():
        try:  # stands in for `async with arc.pgdb.acquire()`
            await asyncio.sleep(3600)
        finally:
            released.set()

    with pytest.raises(HandlerTimeout) as info:
        await run_handler(handler, receive, timeout=0.05, watch_disconnect=True)
    assert info.value.seconds == 0.05
    assert released.is_set(), "the handler must be cancelled (its cleanup run) before run_handler returns"


async def test_a_client_that_disconnects_cancels_the_handler():
    receive, gate = _never_disconnects()
    released = asyncio.Event()

    async def handler():
        try:
            await asyncio.sleep(3600)
        finally:
            released.set()

    asyncio.get_running_loop().call_later(0.05, gate.set)
    with pytest.raises(ClientGone):
        await run_handler(handler, receive, timeout=5, watch_disconnect=True)
    assert released.is_set()


async def test_no_timeout_and_no_watcher_just_awaits_the_handler():
    async def handler():
        await asyncio.sleep(0.05)
        return 7

    async def receive():  # must never be called
        raise AssertionError("receive used")

    assert await run_handler(handler, receive, timeout=None, watch_disconnect=False) == 7


async def test_a_streaming_route_is_not_watched_so_it_can_read_receive_itself():
    seen = []

    async def receive():
        seen.append(1)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def handler():
        await receive()  # the handler consuming its own stream
        return "done"

    assert await run_handler(handler, receive, timeout=None, watch_disconnect=False) == "done"
    assert seen == [1]


async def test_cancelling_the_request_cancels_the_handler():
    receive, _ = _never_disconnects()
    released = asyncio.Event()

    async def handler():
        try:
            await asyncio.sleep(3600)
        finally:
            released.set()

    task = asyncio.ensure_future(run_handler(handler, receive, timeout=30, watch_disconnect=True))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert released.is_set()


async def test_many_hung_handlers_do_not_leave_tasks_behind():
    receive, _ = _never_disconnects()

    async def handler():
        await asyncio.sleep(3600)

    before = len(asyncio.all_tasks())
    for _ in range(20):
        with pytest.raises(HandlerTimeout):
            await run_handler(handler, receive, timeout=0.01, watch_disconnect=True)
    assert len(asyncio.all_tasks()) == before
