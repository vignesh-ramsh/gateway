"""What an API client is told when a plugin calls an address it may not call (the guard is on `block`, see arc.testing)."""

import asyncio
import secrets
import urllib.request

import arc
import httpx
from arc.testing import http_client, run_checks

INSIDE = "http://127.0.0.1:9/"
BLOCKED = (500, "address_blocked", "This URL is blocked. Contact your administrator.")


async def with_arc_http():
    await arc.http.get(INSIDE)


async def unknown_service():
    await arc.http.service("nobody").get("/")


async def with_httpx():
    async with httpx.AsyncClient() as client:
        await client.get(INSIDE)


async def with_httpx_in_a_group():
    async with asyncio.TaskGroup() as group:
        group.create_task(with_httpx())


async def with_urllib():
    await asyncio.to_thread(urllib.request.urlopen, INSIDE)


async def wrapped_by_the_plugin():
    try:
        await with_httpx()
    except httpx.HTTPError as exc:
        raise RuntimeError("the import failed") from exc


async def a_bug():
    raise RuntimeError("a bug")


async def main(check):
    names = {}
    wanted = {
        with_arc_http: (400, "address_refused", "This address can't be used."), unknown_service: BLOCKED, with_httpx: BLOCKED,
        with_httpx_in_a_group: BLOCKED, with_urllib: BLOCKED, wrapped_by_the_plugin: BLOCKED,
        a_bug: (500, "internal_error", "Something went wrong on our side."),
    }  # fmt: skip
    for fn in wanted:
        arc.relay.whitelist(methods=["POST"], roles=["Guest"])(fn)
        names[fn] = next(w.name for w in arc.relay.whitelisted() if w.fn is fn)

    password = "Corr3ct-horse-" + secrets.token_hex(6)
    user = {"username": "blocked", "email": "blocked@example.com", "status": "Active", "has_roles": []}
    await arc.relay.save("_users", {**user, "password_hash": await arc.authn.hash_password(password)})
    async with http_client() as visitor, http_client() as signed_in:
        await signed_in.post("/login", json={"email": user["email"], "password": password})
        headers = {"arc-csrf-token": signed_in.cookies.get("csrf_token") or ""}
        for who, client in (("a visitor", visitor), ("a signed-in user", signed_in)):
            for fn, answer in wanted.items():
                response = await client.post(f"/api/v1/{names[fn]}", json={}, headers=headers if client is signed_in else {})
                body = response.json()
                got = response.status_code, body.get("code"), body.get("error")
                check(f"{who}, {fn.__name__}", got == answer and "127.0.0.1" not in response.text, response.text)


run_checks(main)
