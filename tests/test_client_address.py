"""Whose request it is, behind a proxy: only what a trusted proxy says counts, and a client cannot put its own word in."""

import pytest
from gateway import _check_entry_point, entry_point_target
from gateway.middleware import parse_networks, resolve_client_ip
from gateway_fakes import Kernel, Socket, make_gateway, person, request


def address(*lines, peer="127.0.0.1", trusted="127.0.0.1", name=b"X-Forwarded-For"):
    scope = {"client": (peer, 1), "headers": [(b"host", b"x"), *((name, line) for line in lines)]}
    return resolve_client_ip(scope, trusted_proxies=parse_networks("k", trusted), forwarded_header=b"x-forwarded-for")


def test_the_address_the_proxy_added_is_the_visitor():
    assert address(b"203.0.113.7") == "203.0.113.7"
    assert address(b"1.1.1.1, 203.0.113.7") == "203.0.113.7"  # 1.1.1.1 is what the client claimed


def test_several_header_lines_are_one_list():
    assert address(b"1.1.1.1", b"203.0.113.7") == "203.0.113.7"
    assert address(b"1.1.1.1", b"203.0.113.7", b"10.0.0.9", trusted="127.0.0.1,10.0.0.9") == "203.0.113.7"
    assert address(b"", b"203.0.113.7") == "203.0.113.7"


def test_a_header_from_anyone_else_is_ignored():
    assert address(b"1.1.1.1", peer="203.0.113.7") == "203.0.113.7"
    assert address(b"1.1.1.1", trusted="") == "127.0.0.1"


def test_a_range_of_proxies():
    trusted = "10.0.0.0/24, 2001:db8::/32"
    assert address(b"203.0.113.7, 10.0.0.8", peer="10.0.0.200", trusted=trusted) == "203.0.113.7"
    assert address(b"203.0.113.7", peer="2001:db8::5", trusted=trusted) == "203.0.113.7"
    assert address(b"203.0.113.7", peer="10.0.1.1", trusted=trusted) == "10.0.1.1"


def test_what_is_left_when_the_header_names_no_visitor():
    assert address() == address(b"") == address(b" , ") == "127.0.0.1"
    assert address(b"10.0.0.1, 10.0.0.2", trusted="127.0.0.1,10.0.0.0/8") == "10.0.0.1"
    assert address(b"unknown") == "unknown"  # not an address, so not a trusted one either
    assert resolve_client_ip({"headers": []}, trusted_proxies=parse_networks("k", "127.0.0.1"), forwarded_header=b"x") is None


async def test_http_and_websocket_agree():
    seen = []
    gateway = make_gateway(trusted_proxies=["127.0.0.0/8"], forwarded_header="CF-Connecting-IP")

    async def who(request):
        return {"ip": request.client_ip}

    async def socket(ws):
        seen.append(ws.client_ip)

    gateway.add_route("GET", "/who", who)
    gateway.add_ws_route("/live", socket, roles=["Guest"])
    answer = await request(gateway, "GET", "/who", headers={"CF-Connecting-IP": "203.0.113.7"})
    assert answer.json() == {"ip": "203.0.113.7"}
    await Socket(gateway, "/live", headers={"CF-Connecting-IP": "203.0.113.7"}).close_code()
    assert seen == ["203.0.113.7"]


def test_a_proxy_that_is_no_address_is_refused_by_name():
    with pytest.raises(ValueError, match="gateway_trusted_proxies: 'nginx' is not an IP address"):
        make_gateway(trusted_proxies=["127.0.0.1", "nginx"])
    with pytest.raises(ValueError, match="'nginx' is not an IP address"):
        make_gateway().configure(trusted_proxies=["nginx"])


@pytest.mark.parametrize("page", ["/", " / ", "/?a=1", "/#top", "//evil.example", "admin", "javascript:alert(1)"])
async def test_the_entry_point_cannot_lead_back_to_itself(page):
    assert entry_point_target(page) is None
    with pytest.raises(ValueError, match="is not a page to send a visitor to"):
        _check_entry_point(page)


def test_the_entry_point_may_be_a_page_or_nothing():
    for page in ("/admin/", "/portal?tab=1", "https://app.example.com", "", "  "):
        _check_entry_point(page)
    assert entry_point_target("/portal?tab=1") == "/portal?tab=1"


async def test_a_loop_saved_earlier_shows_the_running_page():
    gateway = make_gateway(kernel=Kernel(settings={"gateway_entry_point": "/"}), people={"s": person("ann")})
    assert (await request(gateway, "GET", "/", cookie="s")).status_code == 200
