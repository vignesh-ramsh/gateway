"""A body that is no JSON is the caller's mistake (400) on a route a plugin adds itself, as it is on an API function. And
what a browser on another allowed site is told before it sends its request."""

import arc
import pytest
from gateway_fakes import make_gateway, request

JSON = {"content-type": "application/json"}


class Order(arc.codec.Struct):
    amount: int


@pytest.fixture
def app():
    gateway = make_gateway(cors_origins=["https://app.example"])

    async def any_json(req):
        return {"got": req.json()}

    async def order(req):
        return {"got": req.json(Order).amount}

    gateway.add_route("POST", "/any", any_json)
    gateway.add_route("POST", "/order", order)
    return gateway


@pytest.mark.parametrize(
    ("path", "body", "status", "code"),
    [
        ("/any", b'{"a": 1}', 200, None), ("/order", b'{"amount": 5}', 200, None),
        ("/any", b"", 400, "invalid_json"), ("/any", b'{"a": ', 400, "invalid_json"), ("/order", b"nope", 400, "invalid_json"),
        ("/order", b'{"amount": "five"}', 400, "invalid_arguments"), ("/order", b"{}", 400, "invalid_arguments"),
    ],
)  # fmt: skip
async def test_a_bad_body_is_a_400(app, path, body, status, code):
    answer = await request(app, "POST", path, content=body, headers=JSON)
    assert (answer.status_code, answer.json().get("code")) == (status, code), answer.text


async def test_the_answer_names_the_field(app):
    assert "amount" in (await request(app, "POST", "/order", content=b"{}", headers=JSON)).json()["error"]


async def test_another_site_may_use_every_method_there_is(app):
    asks = {"origin": "https://app.example", "access-control-request-method": "QUERY"}
    allowed = (await request(app, "OPTIONS", "/any", headers=asks)).headers["access-control-allow-methods"]
    assert set(allowed.split(", ")) == {"GET", "QUERY", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
