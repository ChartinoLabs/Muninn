"""Check IOS-XR summary boundaries and incomplete operational sections."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_BGP = "show bgp instance all all all summary"
_MST = "show spanning-tree mst test"
_PROTOCOLS = "show protocols afi-all all"


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "cisco_iosxr" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


def test_instances(runtime: Muninn) -> None:
    """Allow a VRF with only its state alongside other instances."""
    text = _capture(_BGP, "002").split("BGP Route Distinguisher")[0]
    text = text[text.index("BGP instance") :].replace("Active", "Not Running")
    text = text.replace("0: 'default'", "1: 'backup'")
    result = runtime.parse("ios-xr", _BGP, _capture(_BGP) + text)
    assert result["instances"]["backup"]["vrfs"]["HI-TST"] == {"state": "Not Running"}
    assert len(result["instances"]["default"]["address_families"]) == 2


def test_neighbor_state(runtime: Muninn) -> None:
    """Preserve multiword neighbor states without a speaker block."""
    text = _capture(_BGP, "004").replace("Idle (Admin)", "Waiting for peer")
    text = text[: text.index("Process ")] + text[text.index("Neighbor ") :]
    summary = runtime.parse("ios-xr", "show bgp instance core all all summary", text)[
        "summary"
    ]
    assert "process" not in summary
    assert summary["neighbors"]["50.1.1.8"]["state"] == "Waiting for peer"


def test_wrapped_vlans(runtime: Muninn) -> None:
    """Read all mapped ranges even without a port table."""
    text = (
        _capture(_MST)
        .split("Interface ")[0]
        .replace("1-4094", "1-30,\n  42,\n  45-4094")
    )
    instance = runtime.parse("ios-xr", _MST, text)["instances"]["0"]
    assert instance["mapped_vlans"] == ["1-30", "42", "45-4094"]
    assert "interfaces" not in instance


def test_protocol_names(runtime: Muninn) -> None:
    """Protocol names and process IDs are printed identifiers."""
    text = (
        _capture(_PROTOCOLS)
        .replace("OSPF 1", "OTHER blue")
        .replace("isis 10", "custom red")
    )
    result = runtime.parse("ios-xr", _PROTOCOLS, text)
    sources = result["protocols"]["OTHER"]["blue"]["redistribution"]
    assert sources["custom"]["processes"]["red"]["metric"] == 3333


@pytest.mark.parametrize(
    ("suffix", "cut", "collection", "key"),
    [
        ("interface", "RIP peers", "interfaces", "GigabitEthernet0/0/0/0"),
        ("database", "[1] via", "routes", "1::1/128"),
        ("statistics", "Regular updates", None, "total_messages_sent"),
    ],
)
def test_rip_vrf(
    runtime: Muninn, suffix: str, cut: str, collection: str | None, key: str
) -> None:
    """Accept partial output in a named VRF without adding absent paths or peers."""
    text = _capture(f"show rip ipv6 {suffix}").split(cut)[0]
    result = runtime.parse("ios-xr", f"show rip ipv6 vrf blue {suffix}", text)
    if collection:
        assert not {"via", "peers"}.intersection(result[collection][key])
    else:
        assert result[key] == 105706


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        (_BGP, "10.16.2.2 "),
        (_MST, "Te0/0/0/16"),
        (_PROTOCOLS, "10.64.4.4"),
        ("show rip ipv6", "Timers:"),
        ("show rip ipv6 interface", "packets discarded:"),
        ("show rip ipv6 database", "[1] via"),
        ("show rip ipv6 statistics", "RIB updates:"),
    ],
)
def test_bad_rows(runtime: Muninn, command: str, marker: str) -> None:
    """Reject unreadable and repeated rows instead of losing data."""
    text = _capture(command)
    row = next(line for line in text.splitlines() if marker in line)
    for replacement in ("broken row", row + "\n" + row):
        with pytest.raises(ParseError) as error:
            runtime.parse("ios-xr", command, text.replace(row, replacement, 1))
        assert replacement.splitlines()[-1].strip() in str(error.value)


@pytest.mark.parametrize(
    "marker",
    [
        "10.255.0.1/32",
        "UDP socket descriptor is 176",
        "default          Active",
        "Hostname:",
        "LSP Full:",
        "Maximum paths:",
        "EIGRP metric weight",
        "GigabitEthernet0/0/0/0.200",
    ],
)
def test_bad_protocol_rows(runtime: Muninn, marker: str) -> None:
    """Reject unreadable and repeated rows in every protocol section."""
    text = _capture(_PROTOCOLS, "003")
    row = next(line for line in text.splitlines() if marker in line)
    for replacement in ("broken row", row + "\n" + row):
        with pytest.raises(ParseError) as error:
            runtime.parse("ios-xr", _PROTOCOLS, text.replace(row, replacement, 1))
        assert replacement.splitlines()[-1].strip() in str(error.value)


def test_ipv6_bgp_source(runtime: Muninn) -> None:
    """Read neighbors with an IPv6 address."""
    text = _capture(_PROTOCOLS, "003").replace("10.255.0.2 ", "2001:db8::2 ")
    family = runtime.parse("ios-xr", _PROTOCOLS, text)["protocols"]["BGP"]["65000"][
        "address_families"
    ]["VPNv6 Unicast"]
    assert list(family["routing_information_sources"]) == ["2001:db8::2"]


def test_nexthop_route_policy(runtime: Muninn) -> None:
    """Return the nexthop policy when one is printed."""
    text = _capture(_BGP, "005").replace("route policy: ", "route policy: core", 1)
    families = runtime.parse("ios-xr", _BGP, text)["instances"]["default"][
        "address_families"
    ]
    assert families["VPNv4 Unicast"]["nexthop_route_policy"] == "core"
    assert "nexthop_route_policy" not in families["VPNv6 Unicast"]
