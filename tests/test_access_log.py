"""Who the access log names."""

import logging
from types import SimpleNamespace

import pytest
from gateway.middleware import ACCESS_LOGGER_NAME
from gateway_fakes import make_gateway, person, request

# the email only for an account from before usernames were required
PEOPLE = {"ann": person("ann"), "old": SimpleNamespace(user_id="u2", username=None, email="old@example.com", roles=[])}


@pytest.mark.parametrize(("cookie", "name"), [("ann", "ann"), ("old", "old@example.com"), (None, None)])
async def test_a_request_is_logged_under_the_username(caplog, monkeypatch, cookie, name):
    logger = logging.getLogger(ACCESS_LOGGER_NAME)
    monkeypatch.setattr(logger, "level", logging.INFO)
    logger.manager._clear_cache()  # isEnabledFor() remembers its answer
    logger.addHandler(caplog.handler)
    try:
        await request(make_gateway(people=PEOPLE, access_log="file"), "GET", "/nothing-here", cookie=cookie)
    finally:
        logger.removeHandler(caplog.handler)
        logger.manager._clear_cache()
    names = {r.identity for r in caplog.records if r.name == ACCESS_LOGGER_NAME}
    assert names == {name}
