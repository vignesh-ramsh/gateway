"""CSRF is checked on a write that rides a session cookie, but never on the routes a person uses to sign in.

A browser can hold a dead `arc_session` cookie: an expired session, or one left by another ARC on the same host (cookies
ignore the port). The sign-in form sent it along, the token did not match a session that no longer exists, and every
sign-in was refused with "CSRF token missing or invalid" until the cookie was cleared by hand."""

import pytest
from gateway.middleware import csrf_middleware


class NoAuthn:
    """No authn installed: the middleware falls back to the plain double-submit compare."""

    def has(self, name):
        return False

    def get(self, name):
        raise KeyError(name)


async def _call(path, *, cookie, header=None, method="POST"):
    reached = []

    async def app(scope, receive, send):
        reached.append(path)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent = []

    async def send(message):
        sent.append(message)

    headers = [(b"cookie", cookie.encode())]
    if header is not None:
        headers.append((b"x-csrf-token", header.encode()))
    scope = {"type": "http", "method": method, "path": path, "headers": headers}
    await csrf_middleware(NoAuthn(), enabled=True)(app)(scope, None, send)
    return sent[0]["status"], bool(reached)


STALE = "arc_session=from-another-instance; csrf_token=whatever"


@pytest.mark.parametrize("path", ["/login", "/forgot-password", "/reset-password"])
async def test_a_stale_session_cookie_does_not_stop_the_sign_in_routes(path):
    assert await _call(path, cookie=STALE) == (200, True)


async def test_any_other_write_with_that_cookie_and_no_valid_token_is_still_refused():
    assert await _call("/api/v1/admin.save_row", cookie=STALE) == (403, False)
    assert await _call("/api/v1/admin.save_row", cookie=STALE, header="wrong") == (403, False)


async def test_a_matching_token_still_passes():
    assert await _call("/api/v1/admin.save_row", cookie="arc_session=s; csrf_token=abc", header="abc") == (200, True)


async def test_a_read_is_never_checked():
    assert await _call("/api/v1/admin.list_rows", cookie=STALE, method="GET") == (200, True)


async def test_a_path_that_only_starts_like_a_sign_in_route_is_not_exempt():
    assert await _call("/login/../api/v1/x", cookie=STALE) == (403, False)
    assert await _call("/loginx", cookie=STALE) == (403, False)
