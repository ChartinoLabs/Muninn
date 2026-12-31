"""Exercise AireOS variations using the captured reports."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_ROOT = Path(__file__).parent / "cisco_aireos"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize("feature", ["mobility", "wlan"])
def test_short_summary(runtime: Muninn, feature: str) -> None:
    """Both command spellings select the same report."""
    output = _capture(f"show_{feature}_summary")
    assert runtime.parse("wlc", f"show {feature} sum", output) == runtime.parse(
        "aireos", f"show {feature} summary", output
    )


@pytest.mark.parametrize(
    "directory",
    [
        "show_ap_summary",
        "show_wlan_summary",
        "show_radius_summary",
        "show_port_summary",
        "show_exclusionlist",
    ],
)
def test_bad_row(runtime: Muninn, directory: str) -> None:
    """Reject an unreadable row even after valid entries."""
    output = _capture(directory) + "\nbad row\n"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("wlc", directory.replace("_", " "), output)


def test_duplicate_anchor(runtime: Muninn) -> None:
    """The same IP may serve multiple WLANs but only once per WLAN."""
    output = _capture("show_mobility_anchor").replace("10.0.0.211", "10.0.0.212")
    with pytest.raises(ParseError, match="10.0.0.212"):
        runtime.parse("wlc", "show mobility anchor", output)


def test_down_peer(runtime: Muninn) -> None:
    """Preserve a different peer state and omit unavailable latency."""
    output = _capture("show_redundancy_summary").replace("STANDBY HOT", "DOWN")
    output = output.replace("199 Micro Seconds", "N/A")
    result = runtime.parse("wlc", "show redundancy summary", output)
    assert result["peer_state"] == "DOWN"
    assert "average_redundancy_peer_reachability_latency_microseconds" not in result


def test_address_states(runtime: Muninn) -> None:
    """Retain three distinct states and a literal interface name."""
    output = _capture("show_interface_detailed_management")
    output = output.replace("management", "Gi1").replace("NONE", "TENTATIVE")
    result = runtime.parse("wlc", "show interface detailed Gi1", output)
    entry = result["interfaces"]["Gi1"]
    assert entry["link_local_ipv6"]["state"] == "REACHABLE"
    assert entry["primary_ipv6"]["state"] == "TENTATIVE"
    assert entry["primary_ipv6_gateway"]["state"] == "INCOMPLETE"


def test_invalid_boolean(runtime: Muninn) -> None:
    """Reject a nonboolean value in the DHCP table."""
    output = _capture("show_ap_config_general_AP_test_01").replace("False", "Maybe", 1)
    with pytest.raises(ParseError, match="Maybe"):
        runtime.parse("wlc", "show ap config general AP_test_01", output)


@pytest.mark.parametrize(
    "command",
    ["show interface detailed", "show client detail", "show ap config general"],
)
def test_required_argument(runtime: Muninn, command: str) -> None:
    """The three detail commands require a parameter."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("wlc", command, _capture("show_interface_detailed_management"))


def test_optional_backup_servers(runtime: Muninn) -> None:
    """General fields can resume after the AVC table without backup servers."""
    output = _capture("show_ap_config_general_AP_test_01")
    before, _, tail = output.partition("FlexConnect Backup Auth Radius Servers :")
    output = before + tail[tail.index("AP User Mode") :]
    ap = runtime.parse("wlc", "show ap config general AP_test_01", output)["aps"][
        "AP_test_01"
    ]
    assert "flexconnect_backup_auth_radius_servers" not in ap
    assert ap["ap_user_mode"] == "AUTOMATIC"


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_released_cdp_blocks(runtime: Muninn, os: str) -> None:
    """Preserve handling of incomplete and repeated neighbors on released platforms."""
    output = _capture("show_cdp_neighbors_detail")
    command = "show cdp neighbors detail"
    expected = runtime.parse(os, command, output)
    assert runtime.parse(os, command, output * 2 + "\nDevice ID: partial\n") == expected


@pytest.mark.parametrize("command", ["show interface summary", "ping 12.25.15.1"])
def test_controller_prompt(runtime: Muninn, command: str) -> None:
    """Keep echoed ping parameters and ignore prompts at either end."""
    output = _capture(command.replace(" ", "_").replace(".", "_"))
    body = output.removeprefix(command)
    prompted = f"(Cisco Controller) >{command}\n{body}\n(Cisco Controller) >"
    assert runtime.parse(
        "wlc", command, prompted.replace("\n", "\r\n")
    ) == runtime.parse("wlc", command, output)


@pytest.mark.parametrize(
    ("command", "cell", "path"),
    [
        ("show interface summary", "Yes", "interfaces management ap_manager"),
        (
            "show interface group summary",
            "No",
            "interface_groups intgrp_guest quarantine",
        ),
        ("show port summary", "1000 Full", "ports 1 physical_status"),
        ("show stats port summary", "Down          0", "ports 2 packets_in"),
        ("show ap summary", "IT ", "aps 2800-Default country"),
        ("show ap image all", "0.0.0.0", "aps ESP1-05-NAP01 backup_image"),
        (
            "show ap config general AP_test_01",
            "False",
            "aps AP_test_01 flexconnect_central_dhcp 13 central_dhcp",
        ),
        (
            "show rf-profile summary",
            "No ",
            "rf_profiles High-Client-Density-802.11a applied",
        ),
        (
            "show mobility summary",
            "0.0.0.0",
            "controllers 08:00:27:0a:04:25 multicast_ip",
        ),
        ("show mobility anchor", "   3   ", "wlans 12 10.0.0.211 priority"),
        (
            "show radius summary",
            "5         Disabled",
            "authentication_servers 3 mgmt_timeout",
        ),
        ("show tacacs summary", "5      5", "authentication_servers 1 mgmt_timeout"),
        ("show time", "In Sync", "ntp_servers servers 1 status"),
        ("show wlan summary", "office_wireless", "wlans 17 interface_name"),
    ],
)
def test_blank_cell(runtime: Muninn, command: str, cell: str, path: str) -> None:
    """Blanking one column should affect just that field."""
    output = _capture(command.replace(" ", "_"))
    expected = runtime.parse("wlc", command, output)
    *parents, field = path.split()
    entry = expected
    for key in parents:
        entry = entry[key]
    del entry[field]
    # Some values repeat, so include a neighboring value to select the column.
    blank = {
        "packets_in": "Down           ",
        "mgmt_timeout": "          Disabled" if "radius" in command else "5       ",
    }.get(field, " " * len(cell))
    assert runtime.parse("wlc", command, output.replace(cell, blank, 1)) == expected


@pytest.mark.parametrize(
    ("command", "old", "new", "absent"),
    [
        ("show redundancy detail", "... 0\n", "... N/A\n", "number_of_routes"),
        ("show band-select", "2 cycles", "-- cycles", "cycle_count"),
        ("ping 12.25.15.1", "Receive count=3", "Receive count=N/A", "receive_count"),
    ],
)
def test_missing_quantity(
    runtime: Muninn, command: str, old: str, new: str, absent: str
) -> None:
    """Omit unavailable numbers, including those followed by units."""
    output = _capture(command.replace(" ", "_").replace(".", "_"))
    expected = runtime.parse("wlc", command, output)
    del expected[absent]
    assert runtime.parse("wlc", command, output.replace(old, new)) == expected


def test_missing_threshold(runtime: Muninn) -> None:
    """Keep the sensitivity level without a threshold."""
    output = _capture("show_advanced_802_11a_channel").replace("15 dB", "- dB")
    result = runtime.parse("wlc", "show advanced 802.11a channel", output)
    assert result["dca_sensitivity"] == {"level": "MEDIUM"}


def test_wlan_names(runtime: Muninn) -> None:
    """Spaces inside names do not mark a new column."""
    output = _capture("show_wlan_summary").replace(
        "office_wireless       none", "guest network"
    )
    output = output.replace("Test_lab / Test_lab", "Test_lab / Lab  One")
    wlan = runtime.parse("wlc", "show wlan summary", output)["wlans"]["17"]
    assert wlan == {
        "profile_name": "Test_lab",
        "ssid": "Lab  One",
        "status": "Enabled",
        "interface_name": "guest network",
    }


def test_wrapped_name(runtime: Muninn) -> None:
    """An AP name can extend past the slots heading."""
    name = "building-a-north-wing-conference-room"
    output = _capture("show_ap_summary").replace("2800-Default", name + "\n")
    assert runtime.parse("wlc", "show ap summary", output)["aps"][name]["slots"] == 3


def test_missing_description(runtime: Muninn) -> None:
    """An exclusion can identify just the client."""
    output = _capture("show_exclusionlist").replace("bad-guy", "")
    clients = runtime.parse("wlc", "show exclusionlist", output)[
        "manually_disabled_clients"
    ]
    assert clients["aa:bb:cc:dd:ee:ff"] == {}


@pytest.mark.parametrize("replacement", ["--", "  "])
def test_missing_counts(runtime: Muninn, replacement: str) -> None:
    """Keep the FlexConnect group when counts are unavailable."""
    output = _capture("show_flexconnect_group_summary").replace("Count: 4", "Count: -")
    result = runtime.parse(
        "wlc", "show flexconnect group summary", output.replace("44", replacement)
    )
    assert "count" not in result
    assert result["groups"]["FlexCon Group - Grp1"] == {}


def test_optional_client_heading(runtime: Muninn) -> None:
    """DHCP stays outside DNS even if the roaming list is absent."""
    directory = "show_client_detail_0467f8632acfb"
    output = _capture(directory).replace(
        "Assisted Roaming Prediction List details:", ""
    )
    command = (_ROOT / directory / "command.txt").read_text().strip()
    result = runtime.parse(
        "wlc", command, output.replace("6 secs ago", "- secs ago", 1)
    )
    client = result["clients"]["04:67:f8:63:2a:cfb"]
    assert client["client_dhcp_required"] is False
    assert client["nearby_ap_statistics"]["AP2F-29"]["0"]["0"] == {"signal_dbm": -72}


def test_optional_sip_video(runtime: Muninn) -> None:
    """Best-effort and background admission control apply independently of SIP."""
    before, after = _capture("show_802_11a").split(" CAC SIP-Video Configuration")
    output = before + after[after.index("   Best-effort") :]
    cac = runtime.parse("wlc", "show 802.11a", output)["call_admission_control"]
    assert cac["best_effort_ac_admission_control_acm"] == "Disabled"
    assert cac["background_ac_admission_control_acm"] == "Disabled"
    assert "sip_video" not in cac


def test_invalid_anchor(runtime: Muninn) -> None:
    """A number followed by arbitrary text is not a GLAN anchor."""
    output = _capture("show_mobility_anchor") + "\n1  garbage row"
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("wlc", "show mobility anchor", output)


def test_wrapped_ssid(runtime: Muninn) -> None:
    """A wrapped WLAN row keeps the status and interface on its continuation."""
    output = next((_ROOT / "show_wlan_summary").glob("002_*/input.txt")).read_text()
    row = next(line for line in output.splitlines() if line.startswith("4 "))
    names = "OfficeFloor / " + "x" * 32
    wrapped = row[:9] + names + "\n" + " " * 48 + row[48:]
    result = runtime.parse("wlc", "show wlan sum", output.replace(row, wrapped))
    assert result["wlans"]["4"] == {
        "profile_name": "OfficeFloor",
        "ssid": "x" * 32,
        "status": "Enabled",
        "interface_name": "officefloor_int",
    }
