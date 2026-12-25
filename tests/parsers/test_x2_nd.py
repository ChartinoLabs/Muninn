"""Edge cases for IOS-XE tracking and IPv6 reports."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / re.sub(r"[ :/]", "_", command)
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show device-tracking anchors",
        "show device-tracking capture-policy",
        "show device-tracking database mac",
        "show device-tracking database mac dead.beef.0001",
        "show device-tracking database mac b811.4b0e.2630 details",
        "show device-tracking messages detailed 4",
        "show dhcp-server-tracking database detail",
        "show ipv6 dhcp-ldra statistics",
        "show ipv6 nd ra nat64-prefix",
        "show ipv6 prefix-list detail",
        "show ipv6 route updated",
        "show ipv6 static recursive",
        "show ipv6 virtual-reassembly",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Report unexpected data after a valid row."""
    with pytest.raises(ParseError, match="BAD ROW"):
        runtime.parse("iosxe", command, _capture(command) + "\nBAD ROW")


def test_anchor_state(runtime: Muninn) -> None:
    """A new state can occur without tunnel information."""
    command = "show device-tracking anchors"
    output = _capture(command).replace("READY", "DOWN").replace("100.193.0.2", "-")
    vlan = runtime.parse("iosxe", command, output)["vlans"]["2020"]
    assert vlan["status"] == "DOWN"
    assert "tunnel_source" not in vlan


def test_duplicate_path(runtime: Muninn) -> None:
    """Keep parallel recursive paths and reject an exact repeat."""
    command = "show ipv6 static recursive"
    raw = _capture(command)
    with pytest.raises(ParseError, match="4101::"):
        runtime.parse("iosxe", command, raw + "\n" + raw.splitlines()[-1])


@pytest.mark.parametrize(
    ("command", "argument"),
    [
        ("show ipv6 route multicast", "vrf default"),
        ("show ipv6 route multicast", "10:1:1::/64"),
        ("show ipv6 route multicast", "static"),
        ("show dhcp-server-tracking database", "vlan 20"),
        ("show dhcp-server-tracking database", "vlan 20 detail"),
    ],
)
def test_unproven_filters(runtime: Muninn, command: str, argument: str) -> None:
    """Unfiltered tables do not prove argument support."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", f"{command} {argument}", _capture(command))


def test_topology_entry(runtime: Muninn) -> None:
    """Preserve dotted AS numbers, new states, and unavailable metrics."""
    command = "show ipv6 eigrp topology 5001::/64"
    raw = _capture(command)
    output = (
        raw.replace("AS(101)", "AS(1.101)")
        .replace("Passive", "Active")
        .replace("1000000", "N/A")
        .replace("1 Successor", "- Successor")
        .replace("3072/2816", "3072/--")
    )
    result = runtime.parse("iosxe", command, output)
    route = result["autonomous_systems"]["1.101"]["routes"]["5001::/64"]
    assert route["state"] == "Active"
    path = route["paths"]["vmi1"]["FE80::20C:29FF:FED4:B578"]
    assert "successor_count" not in route and "reported_distance" not in path
    assert "minimum_bandwidth_kbit" not in path["vector_metric"]


def test_malformed_lifetime(runtime: Muninn) -> None:
    """A broken lifetime must not be mistaken for a disposition."""
    command = "show device-tracking messages detailed 4"
    output = _capture(command).replace("0x5==5", "BROKEN")
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    "command", ["show ipv6 ospf interface", "show device-tracking database"]
)
def test_released_annotations(runtime: Muninn, command: str) -> None:
    """Preserve the released parsers' tolerance of extra CLI annotations."""
    raw = _capture(command)
    wrapped = f"sw1#{command}\n{raw}\nExtra annotation\nsw1#"
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, raw
    )


def test_mac_columns(runtime: Muninn) -> None:
    """Blank columns and wrapped ports must leave the other values intact."""
    command = "show device-tracking database mac"
    raw = _capture(command).replace("Twe1/0/42  ", "TwentyFiveGigE1/0/42\n")
    raw = raw.replace("NO TRUST", " " * 8).replace("dna_policy       108", "dna_policy")
    raw = raw.replace("41 s", "-- s").replace("test1            49", "p" * 17 + "49", 1)
    raw = raw.replace("test1            49", "long-policy-name-123\n49")
    raw = raw.replace("TRUSTED", "--").replace("21 s", "never")
    entries = runtime.parse("iosxe", command, raw)["vlans"]["39"]
    assert entries["dead.beef.0001"]["state"] == "MAC-STALE"
    assert "preference_level" not in entries["dead.beef.0001"]
    assert "input_index" not in entries["5c5a.c791.d69f"]
    assert entries["5c5a.c791.d69f"]["policy"] == "dna_policy"
    assert "time_left_seconds" not in entries["0050.56b0.babc"]
    assert entries["0050.56b0.babc"]["policy"] == "p" * 17
    assert entries["0050.56b0.afed"]["time_left_seconds"] == "never"
    assert entries["0050.56b0.afed"]["input_index"] == 49
    assert entries["0050.56b0.afed"]["policy"] == "long-policy-name-123"


def test_filtered_binding(runtime: Muninn) -> None:
    """Missing age and state must not consume a retry timer."""
    command = "show device-tracking database mac dead.beef.0001"
    raw = _capture(command).replace("Twe1/0/41  ", "TwentyFiveGigE1/0/41\n")
    raw = raw.replace("4s ", "   ").replace("REACHABLE", "--")
    entry = runtime.parse("iosxe", command, raw)["vlans"]["38"]["10.10.10.11"][0]
    assert "age" not in entry and "state" not in entry
    assert entry["time_left"] == "308 s"


@pytest.mark.parametrize(
    ("command", "name", "feature"),
    [
        ("show ipv6 destination-guard policy poll", "poll", "Destination Guard"),
        ("show ipv6 nd routing-proxy", "default", "Routing Proxy"),
    ],
)
def test_full_policy_column(
    runtime: Muninn, command: str, name: str, feature: str
) -> None:
    """Keep the entire feature when it touches a full policy column."""
    raw = _capture(command).replace(f"{name:21}{feature}", "p" * 21 + feature)
    raw = raw.replace("vlan all", "")
    targets = runtime.parse("iosxe", command, raw)["targets"]
    for target in targets.values():
        assert target["policies"]["p" * 21] == {feature: {}}


def test_message_placeholders(runtime: Muninn) -> None:
    """Keep addresses even when counts and lifetimes are missing."""
    command = "show device-tracking messages detailed 4"
    raw = (
        _capture(command).replace("1 addresses", "- addresses").replace("0x5==5", "N/A")
    )
    message = runtime.parse("iosxe", command, raw)["messages"][2]
    assert "addresses_advertised" not in message
    assert message["addresses"]["100:50:2:0:1959:ED35:5D2A:3E4B"] == {}


def test_capture_rule_placeholders(runtime: Muninn) -> None:
    """Unavailable policy and match counts differ from zero."""
    command = "show device-tracking capture-policy"
    raw = (
        _capture(command)
        .replace("dhcp_client feature", "wrapped-policy-name\nfeature")
        .replace("rules#:6", "rules#:--")
        .replace("match2 546", "match2 -")
    )
    port = runtime.parse("iosxe", command, raw)["targets"]["GigabitEthernet1/0/4"]
    assert "wrapped-policy-name" in port["software_policies"]
    assert "rule_count" not in port
    assert "match2" not in port["rules"]["DHCP SERVER SOURCE"]


def test_route_fields(runtime: Muninn) -> None:
    """Keep a next hop and its timestamp without a port or metric."""
    command = "show ipv6 route updated"
    raw = (
        _capture(command).replace("23 entries", "-- entries").replace("[1/0]", "[1/-]")
    )
    raw = raw.replace(", GigabitEthernet0/0", "")
    table = runtime.parse("iosxe", command, raw)["vrfs"]["default"]
    route = table["routes"]["2001:2:2:2::2/128"]
    assert "entry_count" not in table and "metric" not in route
    assert route["next_hops"][0] == {
        "next_hop": "2001:10:1:2::2",
        "type": "via",
        "last_updated": "22:57:07 04 December 2017",
    }


@pytest.mark.parametrize(
    ("command", "token", "replacement", "path", "field"),
    [
        (
            "show device-tracking anchors",
            "22020",
            "",
            "vlans 2020 anchors 100.196.0.2",
            "l2vni",
        ),
        ("show dhcp-server-tracking database", "2 entries", "- entries", "", "entries"),
        (
            "show ipv6 cef exact-route 11:1:0:1::1 11:0:0:2::2",
            ", addr 11:0:0:2::2",
            "",
            "",
            "address",
        ),
        ("show ipv6 nhrp summary", "0 nhop", "- nhop", "remote", "nhop"),
        ("show ipv6 nhrp summary", "0 lfib", "", "local", "lfib"),
        (
            "show ipv6 nd ra nat64-prefix",
            "600",
            "N/A",
            "prefixes 1000::/64 TwentyFiveGigE1/0/23",
            "lifetime",
        ),
        (
            "show ipv6 static recursive",
            "distance 1",
            "distance -",
            "vrfs default routes 2001::/64 2005::",
            "distance",
        ),
        (
            "show ipv6 virtual-reassembly",
            "3 seconds",
            "-- seconds",
            "interfaces NVI0 out",
            "timeout_seconds",
        ),
        (
            "show ip prefix-list detail",
            "refcount: 2",
            "refcount: -",
            "address_families ip test",
            "refcount",
        ),
    ],
)
def test_optional_values(
    runtime: Muninn, command: str, token: str, replacement: str, path: str, field: str
) -> None:
    """Omit missing fields without losing the rest of a record."""
    raw = _capture(command)
    assert token in raw
    entry = runtime.parse("iosxe", command, raw.replace(token, replacement))
    for key in path.split():
        entry = entry[key]
    assert field not in entry


def test_missing_transaction_vlan(runtime: Muninn) -> None:
    """A missing VLAN in the transaction table leaves the port intact."""
    command = "show device-tracking database mac b811.4b0e.2630 details"
    raw = _capture(command).replace("7DD585 2045", "7DD585 -")
    entry = runtime.parse("iosxe", command, raw)["transactions"]["7DD585"]
    assert "vlan" not in entry and entry["interface"] == "TenGigabitEthernet1/0/14"


def test_disabled_reassembly(runtime: Muninn) -> None:
    """A disabled interface can have an empty feature line."""
    command = "show ipv6 virtual-reassembly features"
    raw = _capture(command).replace("ENABLED", "DISABLED").replace("NAT64", "")
    entry = runtime.parse("iosxe", command, raw)["interfaces"]["NVI0"]["out"]
    assert entry == {"status": "DISABLED"}
