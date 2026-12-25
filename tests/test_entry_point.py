"""Where the bare address of the server sends people: signed-in ones to `gateway_entry_point`, the others to the login
page, and with no login page to a page that says the server is running."""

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


class _Authn:
    """Whoever sends the cookie is signed in."""

    async def resolve_identity(self, scope):
        return SimpleNamespace(user_id="u1", roles=[]) if (b"cookie", b"arc_session=ann") in scope["headers"] else None


def _app(setting, *, routes=(), login="/authn/"):
    values = {ENTRY_POINT_KEY: setting}
    settings = SimpleNamespace(get=lambda key: values.get(key, False), values=values)
    kernel = SimpleNamespace(settings=settings, has=lambda name: name == "authn", get=lambda _: _Authn())
    app = GatewayProvider(kernel, rate_limit_enabled=False, access_log="off")
    if login:
        app.set_login_redirect(login)
    for path in routes:
        async def handler(request):
            return {"hello": "world"}
        app.add_route("GET", path, handler)
    return app, values


async def _get(app, path="/", method="GET", signed_in=True):
    headers = {"cookie": "arc_session=ann"} if signed_in else {}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        return await client.request(method, path, headers=headers)


def test_the_default_is_the_admin_console():
    assert DEFAULT_ENTRY_POINT == "/admin/"


async def test_signed_in_people_go_to_the_entry_point_and_a_change_applies_at_once():
    app, values = _app("/admin/")
    response = await _get(app)
    assert response.status_code == 302 and response.headers["location"] == "/admin/"
    assert response.headers["cache-control"] == "no-store"
    values[ENTRY_POINT_KEY] = "/portal"
    assert (await _get(app)).headers["location"] == "/portal"
    assert (await _get(app, method="HEAD")).status_code == 302


async def test_signed_out_people_go_to_the_login_page_whatever_the_entry_point_is():
    for setting in ("/admin/", "", "https://app.example.com/start"):
        app, _ = _app(setting)
        response = await _get(app, signed_in=False)
        assert response.status_code == 302 and response.headers["location"] == "/authn/"
        assert response.headers["cache-control"] == "no-store"


async def test_without_a_login_page_signed_out_people_see_that_the_server_runs():
    app, _ = _app("/admin/", login=None)
    response = await _get(app, signed_in=False)
    assert response.status_code == 200 and "running" in response.text and "/admin" not in response.text


async def test_only_the_bare_address_is_redirected():
    app, _ = _app("/admin/")
    assert (await _get(app, "/nothing-here")).status_code == 404


async def test_an_empty_or_invalid_entry_point_is_off_and_a_page_served_at_root_is_kept():
    for setting in ("", "//evil.example"):
        app, _ = _app(setting)
        response = await _get(app)
        assert response.status_code == 200 and "running" in response.text
    app, _ = _app("/admin/", routes=("/",))
    response = await _get(app)
    assert response.status_code == 200 and response.json() == {"hello": "world"}
