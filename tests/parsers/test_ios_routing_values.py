"""Regression tests for AS notation and routing values in IOS and IOS-XE output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


def test_bgp_dotted_local_as_with_options(runtime: Muninn) -> None:
    """Keep both AS numbers separate from local AS options."""
    text = _capture("show_bgp_ipv6_unicast_neighbors/002_local_as_options")
    text = text.replace("remote AS 65002", "remote AS 1.101")
    text = text.replace("local AS 65001", "local AS 2.003")
    result = runtime.parse("ios", "show ip bgp neighbors", text)
    peer = result["neighbors"]["2001:DB8::2"]
    assert (peer["remote_as"], peer["local_as"]) == ("1.101", "2.003")
    with pytest.raises(ParseError, match=r"local AS 2\.003\.4"):
        runtime.parse("ios", "show ip bgp neighbors", text.replace("2.003", "2.003.4"))


def test_bgp_summary_asdot_and_idle(runtime: Muninn) -> None:
    """Preserve dotted AS numbers for idle peers without conversion."""
    text = _capture("show_bgp_summary/002_neighbors_in_state")
    text = text.replace("number 100", "number 1.10").replace(" 200 ", " 2.20 ")
    result = runtime.parse("iosxe", "show bgp summary", text)
    peer = result["neighbors"]["192.168.70.4"]
    assert (result["local_as"], peer["remote_as"], peer["state"]) == (
        "1.10",
        "2.20",
        "Idle",
    )
    with pytest.raises(ParseError, match="192.168.70.4"):
        runtime.parse("iosxe", "show bgp summary", text.replace("2.20 ", "2..20 "))


def test_bgp_aggregator_asdot(runtime: Muninn) -> None:
    """Keep dotted aggregator AS numbers on individual paths."""
    text = _capture("show_bgp_all_detail/001_basic")
    text = text.replace("aggregated by 65000", "aggregated by 1.101")
    result = runtime.parse("iosxe", "show ip bgp all detail", text)
    routes = result["address_families"]["IPv4 Unicast"]["routes"]
    assert routes["198.18.0.0/16"]["paths"][0]["aggregator_as"] == "1.101"


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show ip eigrp neighbors", "show_ip_eigrp_vrf_VRF1_neighbors/001_genie"),
        (
            "show ip eigrp neighbors detail",
            "show_ip_eigrp_vrf_VRF1_neighbors_detail/001_genie",
        ),
    ],
)
def test_eigrp_repeat_address(runtime: Muninn, command: str, case: str) -> None:
    """The same neighbor can appear under another AS or VRF."""
    raw = _capture(case)
    table = raw[raw.index("EIGRP-IPv4") :].strip() + "\n"
    text = table + table.replace("AS(1", "AS(2") + table.replace("VRF1", "BLUE")
    vrfs = runtime.parse("iosxe", command, text)["vrfs"]
    assert len(vrfs["VRF1"]["autonomous_systems"]) == 2
    assert len(vrfs["BLUE"]["autonomous_systems"]) == 1
    with pytest.raises(ParseError, match="Duplicate EIGRP neighbor"):
        runtime.parse("iosxe", command, table + table)


def test_ipv6_eigrp_repeat_address(runtime: Muninn) -> None:
    """Keep wrapped peers distinct by AS and reject unreadable rows."""
    text = _capture("show_ipv6_eigrp_neighbors/002_iol")
    output = text + "\n" + text.replace("AS(42)", "AS(43)")
    result = runtime.parse("iosxe", "show ipv6 eigrp neighbors", output)
    assert set(result["autonomous_systems"]) == {"42", "43"}
    with pytest.raises(ParseError, match="Et0/2.30"):
        runtime.parse(
            "iosxe", "show ipv6 eigrp neighbors", output.replace("100", "?", 1)
        )


def test_protocols_filters(runtime: Muninn) -> None:
    """Read named filters independently of the global setting."""
    text = _capture("show_ip_protocols_vrf_VRF1/001_genie")
    text = text.replace("GigabitEthernet2.100", "Gi2.100").replace(
        "is 100", "is not set"
    )
    text = text.replace(
        "13 (per-user), default is not set", "IN (per-user), default is 42"
    )
    rip = runtime.parse("iosxe", "show ip protocols", text)["protocols"]["rip"]
    incoming = rip["incoming_update_filter_list"]
    assert "all_interfaces" not in incoming
    assert incoming["interfaces"]["GigabitEthernet2.100"]["default"] == "42"
    with pytest.raises(ParseError, match="Gi2.100"):
        runtime.parse(
            "iosxe", "show ip protocols", text.replace("filtered by IN", "bad")
        )


def test_nhrp_preference_per_mapping(runtime: Muninn) -> None:
    """Preferences can be zero or missing and belong to one mapping."""
    text = _capture("show_ip_nhrp_detail/001_preference")
    text = text.replace("Preference: 255", "Preference: 0", 1)
    text = text.replace("Preference: 255", "Preference: N/A", 1)
    mappings = runtime.parse("iosxe", "show ip nhrp", text)["interfaces"]["Tunnel100"]
    assert mappings["100.0.0.2/32"]["100.0.0.2"]["preference"] == 0
    assert "preference" not in mappings["100.0.0.100/32"]["100.0.0.100"]
    with pytest.raises(ParseError, match="Preference: invalid"):
        runtime.parse("iosxe", "show ip nhrp detail", text.replace("255", "invalid", 1))
