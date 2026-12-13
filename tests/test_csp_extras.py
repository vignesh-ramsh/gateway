"""A CSP extra (gateway.add_csp_extra) is asked on every response: one that hangs (it waits on a frozen database)
holds a response up for at most CSP_EXTRAS_TIMEOUT_SECONDS and adds nothing to it, and one that keeps failing is
logged once a minute, not once per response."""

import asyncio
import logging

import pytest
from gateway import middleware

POLICY = "default-src 'self'; img-src 'self'"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(middleware, "CSP_EXTRAS_TIMEOUT_SECONDS", 0.2)
    middleware._csp_extra_warned_at.clear()
    yield
    middleware._csp_extra_warned_at.clear()


async def good():
    return {"img-src": ["https://cdn.example.com"]}


async def hangs():
    await asyncio.Event().wait()


async def fails():
    raise ConnectionError("database down")


async def test_an_extra_that_answers_is_merged():
    assert "https://cdn.example.com" in await middleware._with_extras(POLICY, [good])


async def test_an_extra_that_hangs_is_left_out_after_the_limit_and_the_others_still_count():
    loop = asyncio.get_running_loop()
    started = loop.time()
    policy = await middleware._with_extras(POLICY, [good, hangs])
    assert 0.15 < loop.time() - started < 0.6
    assert "https://cdn.example.com" in policy
    started = loop.time()
    await middleware._with_extras(POLICY, [hangs, hangs, hangs])
    assert loop.time() - started < 0.6  # one limit for all of them together, not one each


async def test_an_extra_that_keeps_failing_is_logged_once(caplog):
    with caplog.at_level(logging.WARNING, logger=middleware._logger.name):
        for _ in range(100):
            assert await middleware._with_extras(POLICY, [fails, good]) != POLICY
        await middleware._with_extras(POLICY, [hangs])
    messages = [r.getMessage() for r in caplog.records]
    assert sum("fails failed" in m for m in messages) == 1
    assert sum("hangs took over" in m for m in messages) == 1
