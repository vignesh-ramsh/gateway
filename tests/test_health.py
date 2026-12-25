"""/healthz and /readyz: only PostgreSQL decides whether a server gets requests; without Redis most requests still work."""

import asyncio
import time

import pytest
from gateway import health
from gateway_fakes import Kernel, make_gateway, request


class Part:
    """A plugin whose health() answers, says no, breaks, or never answers."""

    def __init__(self, state="ok"):
        self.state = state

    async def health(self):
        if self.state == "frozen":
            await asyncio.sleep(60)
        if self.state == "broken":
            raise OSError("connection refused at 10.0.0.7")
        return {"ok": self.state == "ok", "error": "secret detail"}


async def ready(**parts):
    kernel = Kernel(**{name: Part(state) for name, state in parts.items()})
    response = await request(make_gateway(kernel=kernel), "GET", "/readyz")
    return response.status_code, response.json()


@pytest.mark.parametrize(
    ("parts", "code", "status", "checks"),
    [
        ({"pgdb": "ok", "redix": "ok"}, 200, "ok", {"pgdb": "ok", "redix": "ok"}),
        ({"pgdb": "ok", "redix": "down"}, 200, "degraded", {"pgdb": "ok", "redix": "failed"}),
        ({"pgdb": "ok", "redix": "broken"}, 200, "degraded", {"pgdb": "ok", "redix": "failed"}),
        ({"pgdb": "down", "redix": "ok"}, 503, "unavailable", {"pgdb": "failed", "redix": "ok"}),
        ({"pgdb": "down", "redix": "down"}, 503, "unavailable", {"pgdb": "failed", "redix": "failed"}),
        ({"pgdb": "ok"}, 200, "ok", {"pgdb": "ok"}),
    ],
)
async def test_who_decides(parts, code, status, checks):
    got_code, body = await ready(**parts)
    assert (got_code, body["status"], body["checks"]) == (code, status, checks)
    assert "10.0.0.7" not in str(body) and "secret detail" not in str(body)


async def test_a_frozen_redis_does_not_make_the_answer_late():
    start = time.monotonic()
    code, body = await ready(pgdb="ok", redix="frozen")
    assert (code, body["checks"]["redix"]) == (200, "timeout")
    assert time.monotonic() - start < 1


async def test_a_frozen_postgresql_is_not_ready():
    kernel = Kernel(pgdb=Part("frozen"), redix=Part())
    probe = health.ReadinessProbe(kernel, timeout=0.05)
    assert await probe.check() == (False, {"pgdb": "timeout", "redix": "ok"})


async def test_the_log_says_what_readyz_answers(caplog):
    caplog.set_level("WARNING", logger="gateway.health")
    await ready(pgdb="ok", redix="down")
    assert '/readyz now answers 200, "degraded"' in caplog.text
    await ready(pgdb="down", redix="ok")
    assert "/readyz now answers 503" in caplog.text


async def test_healthz_asks_nobody():
    response = await request(make_gateway(kernel=Kernel(pgdb=Part("frozen"))), "GET", "/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})
