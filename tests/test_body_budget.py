"""The memory one worker may spend on request bodies at once: uploads that do not fit wait their turn, and are told to come
back when it takes too long."""

import asyncio

import pytest
from gateway.bodies import RESERVE_MIN_BYTES, BodyBudget, BodyBudgetBusy
from gateway.request import HTTPError
from gateway_fakes import make_gateway, request

MB = 1024 * 1024


async def settled():
    for _ in range(5):
        await asyncio.sleep(0)


async def test_what_does_not_fit_waits_first_come_first_served():
    budget = BodyBudget(10 * MB)
    done = []

    async def upload(name, size):
        taken = await budget.reserve(size)
        done.append(name)
        return taken

    assert await budget.reserve(8 * MB) == 8 * MB
    waiting = [asyncio.create_task(upload(name, size)) for name, size in (("big", 6 * MB), ("small", 1 * MB))]
    await settled()
    assert done == [] and budget.waiting == 2  # the small one would fit, but may not overtake for ever
    budget.release(8 * MB)
    await asyncio.gather(*waiting)
    assert done == ["big", "small"] and budget.in_flight == 7 * MB and budget.waiting == 0


async def test_waiting_too_long_is_refused_and_lets_the_next_one_in():
    budget = BodyBudget(10 * MB, wait_seconds=0.05)
    await budget.reserve(6 * MB)
    too_big = asyncio.create_task(budget.reserve(9 * MB))
    await asyncio.sleep(0.02)
    fits = asyncio.create_task(budget.reserve(4 * MB))
    with pytest.raises(BodyBudgetBusy):
        await too_big
    assert await fits == 4 * MB
    assert (budget.in_flight, budget.waiting, budget.rejected_total) == (10 * MB, 0, 1)


async def test_a_client_that_leaves_while_waiting_takes_nothing_with_it():
    budget = BodyBudget(10 * MB)
    await budget.reserve(10 * MB)
    gone = asyncio.create_task(budget.reserve(5 * MB))
    granted_and_gone = asyncio.create_task(budget.reserve(5 * MB))
    await settled()
    gone.cancel()
    await settled()
    budget.release(10 * MB)  # grants the second one ...
    granted_and_gone.cancel()  # ... which leaves before it can use it
    await asyncio.gather(gone, granted_and_gone, return_exceptions=True)
    assert (budget.in_flight, budget.waiting) == (0, 0)


async def test_a_body_bigger_than_the_whole_budget_gets_in_alone():
    budget = BodyBudget(10 * MB, wait_seconds=0.02)
    assert await budget.reserve(50 * MB) == 50 * MB
    with pytest.raises(BodyBudgetBusy):
        await budget.reserve(1 * MB)


async def test_small_bodies_and_a_limit_of_0_are_not_counted():
    assert await BodyBudget(MB).reserve(RESERVE_MIN_BYTES - 1) == 0
    assert await BodyBudget(0).reserve(500 * MB) == 0


async def test_uploads_through_the_gateway_never_hold_more_than_the_limit():
    gateway = make_gateway(max_inflight_body_bytes=3 * MB, max_body_bytes=5 * MB)
    seen = []

    async def handler(request):
        seen.append(gateway._body_budget.in_flight)
        await asyncio.sleep(0.01)
        return {"size": len(request.body)}

    gateway.add_route("POST", "/upload", handler)
    answers = await asyncio.gather(*(request(gateway, "POST", "/upload", content=b"x" * MB) for _ in range(12)))
    assert [(a.status_code, a.json()["size"]) for a in answers] == [(200, MB)] * 12
    assert max(seen) == 3 * MB and gateway._body_budget.in_flight == 0


async def test_no_room_in_time_is_a_503_that_says_when_to_come_back():
    gateway = make_gateway(max_inflight_body_bytes=MB, max_body_bytes=5 * MB)
    gateway._body_budget._wait_seconds = 0.05
    release = asyncio.Event()

    async def slow(request):
        await release.wait()
        return {}

    gateway.add_route("POST", "/upload", slow)
    first = asyncio.create_task(request(gateway, "POST", "/upload", content=b"x" * MB))
    await asyncio.sleep(0.02)
    refused = await request(gateway, "POST", "/upload", content=b"x" * MB)
    assert refused.status_code == 503 and int(refused.headers["retry-after"]) >= 1
    release.set()
    assert (await first).status_code == 200
    assert gateway._body_budget.in_flight == 0


@pytest.mark.parametrize("ending", ["an error", "too large", "refused before it is read"])
async def test_the_room_is_given_back_however_the_request_ends(ending):
    gateway = make_gateway(max_inflight_body_bytes=4 * MB, max_body_bytes=2 * MB)
    ran = []

    async def handler(request):
        ran.append(1)
        raise RuntimeError("broken")

    def authorize(request):
        if ending == "refused before it is read":
            raise HTTPError(403, {"error": "forbidden"})

    gateway.add_route("POST", "/upload", handler, authorize=authorize)
    size = 3 * MB if ending == "too large" else MB
    response = await request(gateway, "POST", "/upload", content=b"x" * size)
    assert response.status_code == {"an error": 500, "too large": 413}.get(ending, 403)
    assert (len(ran), gateway._body_budget.in_flight) == (1 if ending == "an error" else 0, 0)
