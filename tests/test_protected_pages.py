"""protect_spa: a page that only signed-in people may load sends everybody else to the login page."""

import pytest
from gateway.router import RouterError
from gateway_fakes import make_gateway, person, request


@pytest.fixture
def dist(tmp_path):
    (tmp_path / "dist" / "assets").mkdir(parents=True)
    (tmp_path / "dist" / "index.html").write_text("the console")
    (tmp_path / "dist" / "assets" / "index-DHDKVY9B.js").write_text("its code")
    (tmp_path / "secret.txt").write_text("outside the build folder")
    return tmp_path / "dist"


@pytest.fixture
def app(dist):
    gateway = make_gateway(people={"ann": person("ann")})
    gateway.mount_spa(dist, "admin")
    gateway.mount_spa(dist, "open")
    gateway.protect_spa("admin")
    gateway.set_login_redirect("/authn/")
    return gateway


PATHS = ["/admin", "/admin/", "/admin/users/42", "/admin/index.html", "/admin/assets/index-DHDKVY9B.js", "//admin/"]


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("cookie", [None, "signed-out-long-ago"])
async def test_a_visitor_who_is_not_signed_in_gets_the_login_page_and_nothing_else(app, path, cookie):
    response = await request(app, "GET", "http://testserver" + path, cookie=cookie)
    assert (response.status_code, response.headers["location"]) == (302, "/authn/")
    assert response.headers["cache-control"] == "no-store"  # or the browser would keep sending a signed-in user away
    assert response.content == b""


@pytest.mark.parametrize("path", PATHS)
async def test_a_signed_in_person_gets_the_page(app, path):
    response = await request(app, "GET", "http://testserver" + path, cookie="ann")
    assert response.status_code == 200
    assert response.text == ("its code" if path.endswith(".js") else "the console")


async def test_a_page_that_is_not_protected_is_for_everybody(app):
    assert (await request(app, "GET", "/open/")).text == "the console"


async def test_when_nobody_can_be_identified_the_page_stays_closed(app):
    app._kernel.capabilities["authn"].down = True
    response = await request(app, "GET", "/admin/", cookie="ann")
    assert response.status_code == 302 and response.content == b""


async def test_without_a_login_page_the_visitor_goes_to_the_bare_address(dist):
    gateway = make_gateway()
    gateway.mount_spa(dist, "admin")
    gateway.protect_spa("admin")
    assert (await request(gateway, "GET", "/admin/")).headers["location"] == "/"


@pytest.mark.parametrize("path", ["/open/../secret.txt", "/open/%2e%2e/secret.txt", "/open/assets/../../secret.txt"])
async def test_no_path_reaches_outside_the_build_folder(app, path):
    scope_path = path.replace("%2e", ".")  # a server hands over the decoded path; httpx would tidy it up first
    found = await app._try_serve_spa(scope_path)
    assert found is None or found[0] == b"the console"


def test_mistakes_are_refused_at_start_up(app, dist):
    with pytest.raises(RouterError):
        app.protect_spa("not-mounted")
    with pytest.raises(RouterError):
        app.mount_spa(dist, "admin")
    for address in ("https://elsewhere.example", "//elsewhere.example", "", "javascript:alert(1)"):
        with pytest.raises(RouterError):
            app.set_login_redirect(address)
