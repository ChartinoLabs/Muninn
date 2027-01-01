"""RouterOS wireless row boundaries, quoted values, and command variants."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "mikrotik_routeros"
_WIRELESS = "interface wireless print terse"
_PROFILES = "interface wireless security-profiles print terse"


def _capture(command: str) -> str:
    directory = _FIXTURES / (command.replace(" ", "_") + "_without-paging")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize("command", [_WIRELESS, _PROFILES])
def test_terse_forms(runtime: Muninn, command: str) -> None:
    """Terse output supports both paging forms and slash-separated menus."""
    text = _capture(command)
    expected = runtime.parse("routeros", command + " without-paging", text)
    assert runtime.parse("routeros", "/" + command, text) == expected
    menu = command.replace(" ", "/", command.count(" ") - 1)
    assert runtime.parse("routeros", "/" + menu, text) == expected
    prompt = "[admin@MikroTik] >"
    terminal = f"{prompt} /{menu}\n{text.rstrip()}\n{prompt}".replace("\n", "\r\n")
    assert runtime.parse("routeros", "/" + menu, terminal) == expected
    with pytest.raises(ParserNotFoundError):
        runtime.parse("routeros", command.removesuffix(" terse"), text)


@pytest.mark.parametrize("command", [_WIRELESS, _PROFILES])
def test_invalid_row(runtime: Muninn, command: str) -> None:
    """Reject unreadable data between valid entries and duplicate names."""
    first, rest = _capture(command).split("\n", 1)
    with pytest.raises(ParseError, match="9 broken row"):
        runtime.parse("routeros", command, f"{first}\n  9 broken row\n{rest}")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("routeros", command, f"{first}\n9{first[1:]}")


def test_wireless_rates(runtime: Muninn) -> None:
    """A slash can occur in a wrapped label or inside a quoted SSID."""
    text = _capture(_WIRELESS).replace("ExampleSSID", '"Guest basic-rates-a/g=fast"')
    text = text.replace(" supported-rates-a/g=", "\n    supported-rates-a/g=")
    radios = runtime.parse("routeros", _WIRELESS, text)["interfaces"]
    assert radios["wlan1"]["ssid"] == "Guest basic-rates-a/g=fast"
    assert radios["wlan1"]["basic_rates_b"] == ["1Mbps"]
    assert radios["wlan1"]["basic_rates_a_g"] == ["6Mbps"]
    assert radios["wlan2"]["supported_rates_a_g"][-1] == "54Mbps"
    assert radios["wlan2"]["rate_set"] == "default"


def test_profile_fields(runtime: Muninn) -> None:
    """Preserve quoted keys and reject an invalid yes/no setting."""
    text = _capture(_PROFILES).replace("ExamplePsk123!", '"Example key=a/b=="')
    profiles = runtime.parse("routeros", _PROFILES, text)["profiles"]
    assert profiles["default"]["wpa2_pre_shared_key"] == "Example key=a/b=="
    assert "wpa_pre_shared_key" not in profiles["default"]
    with pytest.raises(ParseError, match="disable-pmkid=maybe"):
        runtime.parse("routeros", _PROFILES, text.replace("pmkid=no", "pmkid=maybe"))


def test_wrapped_wireless_names(runtime: Muninn) -> None:
    """Keep wrapped names separate from the properties on either side."""
    text = _capture(_WIRELESS).replace("ExampleSSID", "Office\n    Guest")
    text = text.replace("security-profile=default", "security-profile=East\n    Wing")
    radio = runtime.parse("routeros", _WIRELESS, text)["interfaces"]["wlan1"]
    assert radio["ssid"] == "Office Guest"
    assert radio["security_profile"] == "East Wing"
    text = _capture(_PROFILES).replace("MikroTik", "East\n    Wing")
    text = text.replace("mschapv2-username=", "mschapv2-username=unknown")
    profile = runtime.parse("routeros", _PROFILES, text)["profiles"]["default"]
    assert profile["supplicant_identity"] == "East Wing"
    assert profile["mschapv2_username"] == "unknown"


def test_empty_wireless_values(runtime: Muninn) -> None:
    """A disabled virtual interface can have an empty SSID and last field."""
    text = (
        _FIXTURES
        / "interface_wireless_print_terse_without-paging/002_virtual/input.txt"
    ).read_text()
    text = text.replace("ExampleGuestSSID3", "").replace("hide-ssid=no", "hide-ssid=-")
    text = text.removesuffix("enabled\n")
    radio = runtime.parse("routeros", _WIRELESS, text)["interfaces"]["wlan8"]
    assert radio["flags"] == ["X"] and radio["multicast_buffering"] == "enabled"
    assert not {"ssid", "hide_ssid", "keepalive_frames"} & radio.keys()


def test_empty_profile_values(runtime: Muninn) -> None:
    """Empty EAP settings and a boolean placeholder leave adjacent values intact."""
    text = _capture(_PROFILES).replace("MikroTik", "").replace("passthrough", "")
    text = text.replace("disable-pmkid=no", "disable-pmkid=--")
    profile = runtime.parse("routeros", _PROFILES, text)["profiles"]["default"]
    assert not {"supplicant_identity", "eap_methods", "disable_pmkid"} & profile.keys()
    assert profile["tls_mode"] == "no-certificates"


def test_bond_mode_placeholder(runtime: Muninn) -> None:
    """Only wireless security profiles give the mode 'none' a meaning."""
    text = (
        _FIXTURES / "interface_bonding_print_detail/001_basic/input.txt"
    ).read_text()
    with pytest.raises(ParseError, match="Missing.*mode"):
        runtime.parse(
            "routeros",
            "interface bonding print detail",
            text.replace("802.3ad", "none"),
        )


def test_log_message_with_slash(runtime: Muninn) -> None:
    """An unquoted slash expression in a log entry remains part of the message."""
    text = (
        _FIXTURES / "log_print_detail_without-paging/001_events/input.txt"
    ).read_text()
    text = text.replace('"lte1 link up"', "lte1 tx/rx=up")
    result = runtime.parse("routeros", "log print detail", text)
    assert result["entries"][-2]["message"] == "lte1 tx/rx=up"
