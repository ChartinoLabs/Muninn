"""Check partial replies and repeated paths in the SD-WAN and IOS-XE captures."""

from pathlib import Path

import pytest

from muninn import Muninn

_FIXTURES = Path(__file__).parent


def test_multiple_paths_for_one_prefix(runtime: Muninn) -> None:
    """Preserve both paths in CLI order without numbering them."""
    path = _FIXTURES / "viptela/show_ip_route/001_lab_manager/input.txt"
    output = path.read_text().replace("169.254.1.0/24", "10.10.0.0/24")
    routes = runtime.parse("viptela", "show ip route", output)["vpns"]["0"]
    assert [row["interface"] for row in routes["10.10.0.0/24"]] == [
        "eth0",
        "cbr-vmanage",
    ]


def test_partial_service(runtime: Muninn) -> None:
    """Keep a disabled service when its status line is absent."""
    path = _FIXTURES / "viptela/request_nms_all_status/001_lab_manager/input.txt"
    output = (
        path.read_text()
        .replace("Status: not running", "", 1)
        .replace("Enabled: true", "Enabled: N/A", 1)
    )
    services = runtime.parse("viptela", "request nms all status", output)["services"]
    assert services["NMS statistics database"] == {"enabled": False}
    assert "enabled" not in services["NMS service proxy"]


@pytest.mark.parametrize(
    ("os_name", "fixture", "command"),
    [
        (
            "iosxe",
            "show_sdwan_control_local-properties/001_lab_edge1",
            "show sdwan control local-properties",
        ),
        (
            "viptela",
            "show_control_local-properties/001_lab_manager",
            "show control local-properties",
        ),
    ],
)
def test_zero_peers(runtime: Muninn, os_name: str, fixture: str, command: str) -> None:
    """Distinguish zero peers from an absent WAN table and unknown flags."""
    path = _FIXTURES / os_name / fixture / "input.txt"
    output = path.read_text().split("INDEX")[0].rstrip().removesuffix("1") + "0"
    result = runtime.parse(
        os_name, command, output.replace("TRUE", "unknown").replace("FALSE", "unknown")
    )
    assert result["vbond_peers"] == {}
    assert "wan_interfaces" not in result
    assert "port_hopped" not in result


def test_wlan_count_and_missing_security(runtime: Muninn) -> None:
    """Only an explicit zero count establishes an empty WLAN table."""
    path = _FIXTURES / "iosxe/show_wlan_summary/001_four_wlans/input.txt"
    output = path.read_text()
    count = output.splitlines()[0]
    assert runtime.parse("iosxe", "show wlan summary", count) == {"number_of_wlans": 4}
    assert (
        runtime.parse("iosxe", "show wlan summary", count.replace("4", "0"))["wlans"]
        == {}
    )
    wlans = runtime.parse("iosxe", "show wlan summary", output.replace("[open]", "-"))[
        "wlans"
    ]
    assert "security" not in wlans["1"]


def test_mka_remark_without_time(runtime: Muninn) -> None:
    """Keep a timer remark and omit missing time and peer SSCI."""
    path = (
        _FIXTURES / "iosxe/show_mka_sessions_detail/001_rekeyed_subinterface/input.txt"
    )
    output = (
        path.read_text()
        .replace("0s (Not enabled)", "(Not enabled)")
        .replace("YES            0", "YES            -")
    )
    sessions = runtime.parse("iosxe", "show mka sessions detail", output)["sessions"]
    entry = sessions["GigabitEthernet0/0/1.101"]["01"]
    assert entry["delay_protection_timer"] == {"detail": "Not enabled"}
    assert "ssci" not in next(iter(entry["live_peers"].values()))


def test_certificate_without_usage_values(runtime: Muninn) -> None:
    """A missing usage line must not consume the next extension heading."""
    path = _FIXTURES / "iosxe/show_sdwan_certificate_installed/001_lab_edge1/input.txt"
    output = path.read_text().replace("Digital Signature, Key Encipherment", "")
    result = runtime.parse("iosxe", "show sdwan certificate installed", output)
    assert "key_usage" not in result
    assert result["extended_key_usage"] == [
        "TLS Web Server Authentication",
        "TLS Web Client Authentication",
    ]
