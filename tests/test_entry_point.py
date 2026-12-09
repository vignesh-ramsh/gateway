"""gateway_entry_point: where the bare address of the server sends people."""

from types import SimpleNamespace

import httpx
import pytest

from gateway import DEFAULT_ENTRY_POINT, ENTRY_POINT_KEY, GatewayProvider, entry_point_target


@pytest.mark.parametrize("value, expected", [
    ("/admin/login", "/admin/login"),
    ("  /portal  ", "/portal"),
    ("https://app.example.com/start", "https://app.example.com/start"),
    ("HTTP://example.com", "HTTP://example.com"),
    ("", None),
    (None, None),
    ("admin/login", None),
    ("//evil.example", None),
    ("/\\evil.example", None),
    ("javascript:alert(1)", None),
    ("/ok\r\nSet-Cookie: x=1", None),
    ("https://a b.example", None),
])
def test_only_a_site_path_or_an_http_address_is_a_valid_entry_point(value, expected):
    assert entry_point_target(value) == expected


def _app(setting, *, routes=()):
    values = {ENTRY_POINT_KEY: setting}
    settings = SimpleNamespace(get=lambda key: values.get(key, False), values=values)
    kernel = SimpleNamespace(settings=settings, has=lambda _: False)
    app = GatewayProvider(kernel, rate_limit_enabled=False, access_log="off")
    for path in routes:
        async def handler(request):
            return {"hello": "world"}
        app.add_route("GET", path, handler)
    return app, values


async def _get(app, path="/", method="GET"):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        return await client.request(method, path)


def test_the_default_is_the_admin_sign_in_page():
    assert DEFAULT_ENTRY_POINT == "/admin/login"


async def test_the_bare_address_redirects_to_the_entry_point_and_a_change_applies_at_once():
    app, values = _app("/admin/login")
    response = await _get(app)
    assert response.status_code == 302 and response.headers["location"] == "/admin/login"
    assert response.headers["cache-control"] == "no-store"
    values[ENTRY_POINT_KEY] = "/portal"
    assert (await _get(app)).headers["location"] == "/portal"
    assert (await _get(app, method="HEAD")).status_code == 302


async def test_only_the_bare_address_is_redirected():
    app, _ = _app("/admin/login")
    assert (await _get(app, "/nothing-here")).status_code == 404


async def test_an_empty_or_invalid_entry_point_is_off_and_a_page_served_at_root_is_kept():
    for setting in ("", "//evil.example"):
        app, _ = _app(setting)
        assert (await _get(app)).status_code == 404
    app, _ = _app("/admin/login", routes=("/",))
    response = await _get(app)
    assert response.status_code == 200 and response.json() == {"hello": "world"}
