"""The gateway settings that stop the next start, or every request, when they hold a bad value are checked when they
are written.

`gateway_rate_limit_exempt` and the two body-size limits are read once, at boot, and a bad value used to be stored
without a word and then crash-loop the gateway. They declare a `check`, which `arc settings set` and the admin
Settings page run before anything is stored."""

import pytest
from arc.runtime import Kernel
from arc.settings import SettingsError, SettingsManager
from gateway import _size_in_bytes
from gateway.middleware import parse_networks


def test_a_size_must_be_a_whole_number_of_bytes_not_below_zero():
    check = _size_in_bytes("gateway_max_json_body_bytes", "use 0 for no separate ceiling")
    check("0")
    check("2097152")
    check(" 1024 ")
    with pytest.raises(ValueError, match=r"gateway_max_json_body_bytes: -5 is not a size in bytes \(use 0 for no separate ceiling\)"):
        check("-5")


def test_text_that_is_not_a_number_is_left_to_the_settings_own_type_check():
    _size_in_bytes("k", "x")("lots")  # does not raise: the declared int type says what is wrong


def test_a_list_of_networks_names_the_entry_that_is_not_one():
    parse_networks("gateway_rate_limit_exempt", "203.0.113.0/24, 10.1.2.3")
    with pytest.raises(ValueError, match="gateway_rate_limit_exempt: 'office' is not an IP address or CIDR range"):
        parse_networks("gateway_rate_limit_exempt", "10.1.2.3, office")


@pytest.fixture
def registered(tmp_path):
    """registered(**already_saved) -> the kernel after gateway.register(), as ARC starts it."""
    import gateway

    (tmp_path / ".arc").mkdir()
    (tmp_path / ".arc" / "arc.toml").write_text('[project]\nname = "shop"\n')

    def start(**saved):
        kernel = Kernel()
        kernel.settings = SettingsManager(tmp_path / ".arc")
        for key, value in saved.items():
            kernel.settings.set(key, value)
        gateway.register(kernel)
        return kernel

    return start


@pytest.mark.parametrize(
    ("key", "bad", "good"),
    [
        ("gateway_handler_timeout_seconds", ["-1"], ["0", "60"]),
        ("gateway_body_idle_timeout_seconds", ["-30"], ["0", "5"]),
        ("gateway_rate_limit_requests", ["0", "-300"], ["1"]),
        ("gateway_rate_limit_window_seconds", ["0", "-1"], ["1"]),
        ("gateway_rate_limit_flood_requests", ["-1"], ["0"]),
        ("gateway_max_body_bytes", ["0", "-1"], ["1", "10485760"]),
        ("gateway_access_log", ["files", "", "File"], ["file", "console", "off"]),
        ("gateway_trusted_proxies", ["nginx", "127.0.0.1,localhost", "10.0.0.0/33"], ["", "127.0.0.1", "127.0.0.1, 10.0.0.0/24, ::1"]),
        ("gateway_entry_point", ["/", "//evil.example", "admin"], ["", "/portal", "https://app.example.com"]),
    ],
)
def test_a_value_the_gateway_could_not_use_is_never_saved(registered, key, bad, good):
    settings = registered().settings
    before = settings.get(key)
    for value in bad:
        with pytest.raises(SettingsError, match=key):
            settings.set(key, value)
        assert settings.get(key) == before
    for value in good:
        settings.set(key, value)
        assert str(settings.get(key)) == value


def test_a_proxy_saved_before_it_was_checked_does_not_stop_the_start(registered):
    kernel = registered(gateway_trusted_proxies="localhost, 127.0.0.1, 10.0.0.0/8")
    assert [str(network) for network in kernel.get("gateway")._trusted_proxies] == ["127.0.0.1/32", "10.0.0.0/8"]
    assert any("'localhost' is not an IP address" in str(note) and "ignored" in str(note) for note in kernel.advisories)


def test_the_register_function_declares_a_check_for_each_of_them():
    import inspect

    import gateway

    src = inspect.getsource(gateway.register)
    for key in ("RATE_LIMIT_EXEMPT_KEY", "MAX_JSON_BODY_BYTES_KEY", "MAX_INFLIGHT_BODY_BYTES_KEY"):
        block = src[src.index(f"{key},\n") :]
        block = block[: block.index("    )\n")]
        assert "check=" in block, f"{key} is declared without a check"
