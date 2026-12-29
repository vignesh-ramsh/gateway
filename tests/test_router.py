"""Which route a request reaches. The two kinds, HTTP and WebSocket, are looked up apart: the roles of a WebSocket are
checked while it connects, so an HTTP request that reached its handler would skip them."""

import pytest
from gateway.router import Router, RouterError
from gateway_fakes import Socket, make_gateway, person, request

PEOPLE = {"bob": person("bob"), "hana": person("hana", "HR")}


@pytest.fixture
def ran():
    return []


@pytest.fixture
def app(ran):
    gateway = make_gateway(people=dict(PEOPLE))

    async def salaries(ws):
        ran.append(ws)
        await ws.accept()

    gateway.add_ws_route("/live/{what}", salaries, roles=["HR"])
    return gateway


@pytest.mark.parametrize("method", ["WEBSOCKET", "websocket", "WebSocket", "GET", "POST"])
@pytest.mark.parametrize("cookie", [None, "bob", "hana"])
async def test_an_http_request_never_reaches_a_websocket_handler(app, ran, method, cookie):
    answer = await request(app, method, "/live/salary", cookie=cookie)
    assert answer.status_code == 404
    assert ran == []


async def test_a_websocket_still_connects_by_its_roles(app, ran):
    socket = Socket(app, "/live/salary", cookie="hana")
    assert await socket.opened()
    socket.leave()
    assert not await Socket(app, "/live/salary", cookie="bob").opened()
    assert [ws.path_params for ws in ran] == [{"what": "salary"}]


async def test_one_path_can_serve_both_kinds(app, ran):
    async def page(request):
        return {"what": request.path_params["what"]}

    app.add_route("GET", "/live/{what}", page)
    assert (await request(app, "GET", "/live/salary")).json() == {"what": "salary"}
    refused = await request(app, "WEBSOCKET", "/live/salary")
    assert (refused.status_code, refused.headers["allow"]) == (405, "GET")
    socket = Socket(app, "/live/salary", cookie="hana")
    assert await socket.opened()
    socket.leave()


def test_the_list_of_routes_still_holds_both_kinds(app):
    async def page(request):
        return None

    app.add_route("GET", "/live/{what}", page)
    listed = [(r["method"], r["path"], r["websocket"]) for r in app.proxy_facts()["routes"] if r["path"].startswith("/live")]
    assert listed == [("GET", "/live/{what}", False), ("WEBSOCKET", "/live/{what}", True)]


def test_websocket_is_not_a_method_a_route_can_be_added_with():
    router = Router()
    with pytest.raises(RouterError, match="add_ws_route"):
        router.add_route("websocket", "/live", print)
    router.add_ws_route("/live", print)
    with pytest.raises(RouterError, match="already registered"):
        router.add_ws_route("/live/", print)
