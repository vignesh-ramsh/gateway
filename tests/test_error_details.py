"""What the answer to an unexpected error says: nothing about it, except to those `gateway_debug_roles` names, and to them
without the values of secret settings."""

from pathlib import Path

import pytest
from gateway_fakes import Kernel, make_gateway, person, request

TOKEN = "tok-3f9a7c21e8"
PEOPLE = {"root": person("root", "*"), "helper": person("helper", "Support"), "ann": person("ann", "Sales")}


async def failing(app, message, cookie):
    async def handler(request):
        raise RuntimeError(message)

    app.add_route("GET", "/fails", handler)
    response = await request(app, "GET", "/fails", cookie=cookie)
    assert response.status_code == 500
    return response.text


def app(roles="Superuser", secrets=(TOKEN,), **settings):
    return make_gateway(kernel=Kernel(settings={"gateway_debug_roles": roles, **settings}, secrets=secrets), people=PEOPLE)


@pytest.mark.parametrize(
    ("roles", "cookie", "told"),
    [
        ("Superuser", None, False), ("Superuser", "ann", False), ("Superuser", "root", True),
        ("Support, Other", "helper", True), ("Support, Other", "ann", False),
        ("*", "ann", True), ("*", None, False), ("", "root", False),
    ],
)  # fmt: skip
async def test_who_is_told_what_went_wrong(roles, cookie, told):
    text = await failing(app(roles), "the pump is broken", cookie)
    assert ("the pump is broken" in text, "Traceback" in text) == (told, told)


async def test_gateway_debug_tells_everybody_but_still_hides_secrets():
    text = await failing(app(gateway_debug=True), f"refused {TOKEN}", None)
    assert "refused" in text and TOKEN not in text


async def test_every_secret_is_hidden_wherever_it_appears():
    dsn = "postgresql://arc:pa55word-x9@db.internal/arc"
    text = await failing(app(secrets=[TOKEN, dsn]), f"{TOKEN} then {dsn}, again {TOKEN}", "root")
    assert TOKEN not in text and "pa55word-x9" not in text and text.count("***REDACTED***") >= 3


async def test_a_short_value_is_not_hidden_or_it_would_blank_out_ordinary_words():
    assert "the pump" in await failing(app(secrets=["the", ""]), "the pump", "root")


@pytest.mark.xfail(strict=True, reason="known gap: the text is shown as it is when the settings store cannot be read")
async def test_when_the_secrets_cannot_be_read_none_is_shown():
    gateway = app()

    def unreadable():
        raise OSError("the settings store is locked")

    gateway._kernel.settings.secret_values_for_redaction = unreadable
    assert TOKEN not in await failing(gateway, f"refused {TOKEN}", "root")


@pytest.mark.xfail(strict=True, reason="known gap: the shorter secret is replaced first and leaves the rest of the longer one")
async def test_a_secret_that_begins_like_another_is_hidden_whole():
    text = await failing(app(secrets=[TOKEN, TOKEN + "-and-the-rest"]), f"refused {TOKEN}-and-the-rest", "root")
    assert "and-the-rest" not in text


@pytest.mark.xfail(strict=True, reason="known gap: only the whole value of a setting is looked for")
async def test_the_password_inside_a_connection_address_is_hidden_on_its_own():
    text = await failing(app(secrets=["postgresql://arc:pa55word-x9@db.internal/arc"]), "password 'pa55word-x9' refused", "root")
    assert "pa55word-x9" not in text


async def test_the_folder_the_project_is_in_is_left_out():
    kernel = Kernel(settings={"gateway_debug_roles": "Superuser"}, project_root=Path(__file__).parents[1])
    text = await failing(make_gateway(kernel=kernel, people=PEOPLE), "broken", "root")
    assert "gateway/__init__.py" in text and str(Path(__file__).parents[1]) not in text
