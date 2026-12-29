"""A deadline, and a client-gone check, around one route handler.

Without this a handler that never returns (a call to a service that went silent, a lock nobody releases)
runs for ever, and so does everything it holds: above all its database connection. Each such request pins
one connection of the pool, and once enough are pinned every request that needs the database waits for
one, login included, until the process is restarted. Neither the client giving up nor a proxy in front
(nginx answers 504 and closes its side) stops the handler: only cancelling it does, which makes its
`async with arc.pgdb.acquire()` give the connection back.

`run_handler` runs the handler as a task and ends it when the first of these happens:

  * it returns (the normal case: the result is handed back);
  * `timeout` seconds pass: the handler is cancelled and `HandlerTimeout` is raised;
  * the client disconnects (the ASGI server delivers `http.disconnect`): the handler is cancelled and
    `ClientGone` is raised, since there is nobody to answer.

A route that streams its request body (`stream_body=True`) reads `receive` itself, so it is run without
the disconnect watcher, and without a deadline unless it was given one (a big upload is bounded by the
body idle timeout instead).
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from typing import Any


class HandlerTimeout(Exception):
    """The handler did not finish within the deadline and was cancelled."""

    def __init__(self, seconds: float) -> None:
        super().__init__(f"handler did not finish within {seconds:g}s")
        self.seconds = seconds


class ClientGone(Exception):
    """The client disconnected while the handler was running; the handler was cancelled."""


async def _watch_disconnect(receive: Callable[[], Awaitable[dict]]) -> None:
    """Returns when the server reports the client gone. The request body has already been read, so
    anything else `receive` hands over is ignored."""
    while True:
        message = await receive()
        if message.get("type") == "http.disconnect":
            return


async def _cancel(task: asyncio.Task) -> None:
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError, Exception):
        await task


async def run_handler(
    handler_call: Callable[[], Awaitable[Any]],
    receive: Callable[[], Awaitable[dict]],
    *,
    timeout: float | None,
    watch_disconnect: bool,
) -> Any:
    if timeout is not None and timeout <= 0:
        timeout = None  # 0 is "no limit"; a number below it would end every request before it began
    if timeout is None and not watch_disconnect:
        return await handler_call()

    work = asyncio.ensure_future(handler_call())
    watcher = asyncio.ensure_future(_watch_disconnect(receive)) if watch_disconnect else None
    waiting: set[asyncio.Future] = {work} | ({watcher} if watcher else set())
    try:
        done, _ = await asyncio.wait(waiting, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
    except asyncio.CancelledError:
        # This request itself was cancelled (server shutdown): take the handler down with it.
        await _cancel(work)
        if watcher:
            await _cancel(watcher)
        raise

    if work in done:
        if watcher:
            await _cancel(watcher)
        return work.result()  # re-raises the handler's own exception

    await _cancel(work)
    if watcher:
        if watcher in done:
            raise ClientGone()
        await _cancel(watcher)
    raise HandlerTimeout(timeout or 0)
