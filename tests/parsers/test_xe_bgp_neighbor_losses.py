"""Regression tests for the shared IOS and IOS-XE neighbor reader."""

import re
from pathlib import Path
from textwrap import indent

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


def test_indented_outer_headings(runtime: Muninn) -> None:
    """Retain empty headings without assigning them to the preceding peer."""
    raw = _capture("show_bgp_all_neighbors/002_multiple_neighbors_with_vrfs")
    result = runtime.parse("iosxe", "show bgp all neighbors", indent(raw, "    "))
    assert result["address_family_headings"] == {
        "IPv4 Unicast": [],
        "VPNv4 Unicast": ["10.16.2.2", "10.4.6.6"],
        "IPv4 Multicast": [],
        "VPNv6 Multicast": [],
    }
    peer = result["vrfs"]["VRF1"]["neighbors"]["10.4.6.6"]
    assert "address_families" not in peer
    assert peer["foreign_port"] == 11010


def test_flat_session_with_new_state(runtime: Muninn) -> None:
    """Read a down peer without requiring capabilities or a TCP session."""
    raw = _capture("show_bgp_all_neighbors_100.64.0.1/001_dotted_as")
    result = runtime.parse(
        "iosxe", "show bgp all neighbors", raw.replace("Idle", "Wait")
    )
    peer = result["vrfs"]["default"]["neighbors"]["100.64.0.1"]
    assert peer["bgp_state"] == "Wait"
    assert peer["state_duration"] == "06:06:59"
    assert peer["configured_hold_time_seconds"] == 15
    assert "hold_time" not in peer
    assert "last_update_received" not in peer
    assert "tcp" not in peer


@pytest.mark.parametrize(
    "label",
    ["Updates:", "Prefixes Current:", "Invalid Path:", "Retrans ", "SRTT:"],
)
def test_unreadable_neighbor_row(runtime: Muninn, label: str) -> None:
    """Malformed rows remain visible in the error, even in optional tables."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    row = next(
        line.strip() for line in raw.splitlines() if line.strip().startswith(label)
    )
    broken = row + " invalid"
    with pytest.raises(ParseError, match=re.escape(broken)):
        runtime.parse("ios", "show ip bgp neighbors", raw.replace(row, broken))


def test_duplicate_neighbor(runtime: Muninn) -> None:
    """Only different headings or VRFs may repeat the same peer."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    with pytest.raises(ParseError, match="20.30.255.14"):
        runtime.parse("iosxe", "show ip bgp neighbors", raw + "\n" + raw)


def test_flat_family_and_prompts(runtime: Muninn) -> None:
    """An unindented session can still have inner address families."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    command = "show ip bgp neighbors"
    flat = "\r\n".join(line.lstrip() for line in raw.splitlines())
    result = runtime.parse("ios", command, f"R1>{command}\r\n{flat}\r\nR1>")
    assert result == runtime.parse("ios", command, raw)


def test_wrapped_header_and_shared_address(runtime: Muninn) -> None:
    """Preserve both VRFs when a long VRF name wraps the neighbor header."""
    raw = _capture("show_bgp_all_neighbors/002_multiple_neighbors_with_vrfs")
    vrf = "customer-" + "x" * 48
    raw = raw.replace("10.4.6.6", "10.16.2.2").replace("VRF1,  ", f"{vrf},\n  ")
    vrfs = runtime.parse("iosxe", "show bgp all neighbors", raw)["vrfs"]
    assert vrfs["default"]["neighbors"]["10.16.2.2"]["remote_as"] == "100"
    assert vrfs[vrf]["neighbors"]["10.16.2.2"]["remote_as"] == "300"


def test_extra_detail_does_not_end_sections(runtime: Muninn) -> None:
    """Extra IOS lines must not hide the following capability or family values."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    edited = raw.replace("internal link", "internal link, extra detail")
    for label in (
        "BGP version",
        "Route refresh:",
        "Default minimum",
        "Output queue size",
    ):
        edited = edited.replace(label, f"New feature: enabled\n  {label}")
    command = "show ip bgp neighbors"
    assert runtime.parse("ios", command, edited) == runtime.parse("ios", command, raw)


def test_placeholder_fields(runtime: Muninn) -> None:
    """Only the unavailable fields disappear from multi-value lines."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    raw = raw.replace("hold time is 180", "hold time is --")
    raw = raw.replace("neighbor version 270/0", "neighbor version 270/N/A")
    raw = raw.replace("Foreign port: 179", "Foreign port:")
    raw = raw.replace("SRTT: 1000", "SRTT: -").replace(
        "83827          1", "83827          -"
    )
    peer = runtime.parse("ios", "show ip bgp neighbors", raw)["neighbors"][
        "20.30.255.14"
    ]
    assert "hold_time" not in peer and peer["keepalive_interval"] == 60
    assert "foreign_port" not in peer and peer["foreign_host"] == "20.30.255.14"
    family = peer["address_families"]["IPv4 Unicast"]
    assert "neighbor_version_suffix" not in family and family["neighbor_version"] == 270
    tcp = peer["tcp"]
    assert "srtt_ms" not in tcp and tcp["rtto_ms"] == 1003
    assert tcp["event_timers"]["Retrans"] == {"starts": 83827, "next": "0x0"}


def test_blank_counter_columns(runtime: Muninn) -> None:
    """A blank column never changes the direction of a count."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    raw = raw.replace("1         94", "          94").replace(
        "83823      84638", "83823"
    )
    raw = raw.replace("0        113 (Consumes", "         113 (Consumes")
    raw = raw.replace("52        n/a", "52")
    peer = runtime.parse("ios", "show ip bgp neighbors", raw)["neighbors"][
        "20.30.255.14"
    ]
    stats = peer["message_stats"]
    assert "updates_sent" not in stats and stats["updates_rcvd"] == 94
    assert "keepalives_rcvd" not in stats and stats["keepalives_sent"] == 83823
    family = peer["address_families"]["IPv4 Unicast"]
    activity = family["prefix_activity"]
    assert "prefixes_current_sent" not in activity
    assert activity["prefixes_current_rcvd"] == 113
    assert activity["prefixes_current_bytes"] == 6328
    assert family["local_policy_denied_prefixes"]["Invalid Path"] == {"outbound": 52}


def test_duplicate_partial_rows(runtime: Muninn) -> None:
    """Complementary placeholders must not hide a duplicate row."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    raw = raw.replace(
        "1         94", "1          -\n    Updates:                -         94"
    )
    with pytest.raises(ParseError, match="Updates:"):
        runtime.parse("ios", "show ip bgp neighbors", raw)


def test_missing_optional_rows(runtime: Muninn) -> None:
    """An empty capability and absent column labels leave later fields intact."""
    raw = _capture("show_bgp_all_neighbors/003_dotted_as")
    raw = raw.replace("IPv4 Unicast (was not preserved)", "").replace(
        "Sent       Rcvd", ""
    )
    result = runtime.parse("iosxe", "show bgp all neighbors", raw)
    peer = result["vrfs"]["default"]["neighbors"]["10.4.11.2"]
    assert "address_families_advertised_by_peer" not in peer["neighbor_capabilities"]
    assert (
        peer["neighbor_capabilities"]["enhanced_refresh"] == "advertised and received"
    )
    assert peer["message_stats"]["updates_rcvd"] == 25


def test_sparse_event_timers(runtime: Muninn) -> None:
    """Keep each remaining value under its own timer column."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    raw = raw.replace("83827          1", "               1")
    raw = raw.replace("84719      83274", "84719           ")
    raw = raw.replace(
        "TimeWait            0          0             0x0",
        "TimeWait            0          0",
    )
    result = runtime.parse("ios", "show ip bgp neighbors", raw)
    timers = result["neighbors"]["20.30.255.14"]["tcp"]["event_timers"]
    assert timers["Retrans"] == {"wakeups": 1, "next": "0x0"}
    assert timers["AckHold"] == {"starts": 84719, "next": "0x0"}
    assert timers["TimeWait"] == {"starts": 0, "wakeups": 0}


@pytest.mark.parametrize(
    "label",
    [
        "1 active,",
        "Route refresh:",
        "Session:",
        "Opens:",
        "Prefix activity:",
        "Timer ",
        "Rcvd:",
    ],
)
def test_garbage_under_heading(runtime: Muninn, label: str) -> None:
    """Unfamiliar session details must not relax tabular row validation."""
    raw = _capture("show_ip_bgp_neighbors/001_basic")
    edited = raw.replace(label, f"unreadable row\n    {label}", 1)
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("ios", "show ip bgp neighbors", edited)
