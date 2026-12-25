"""IOS-XE OSPFv3 edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    return next(
        (_FIXTURES / command.replace(" ", "_")).glob("001_*/input.txt")
    ).read_text()


def test_down_neighbor(runtime: Muninn) -> None:
    """Keep new state words and omit missing columns on an inactive adjacency."""
    command = "show ospfv3 1 neighbor"
    output = _capture(command).replace("FULL/", "DOWN/").replace("00:01:57", "never")
    output = output.replace("23              vmi1", "-               vmi1")
    process = runtime.parse("iosxe", command, output)["processes"]["1"]
    neighbors = process["address_families"]["ipv4"]["neighbors"]
    assert neighbors["vmi1"]["100.100.100.100"] == {
        "priority": 0,
        "state": "DOWN",
        "dead_time": "never",
    }


@pytest.mark.parametrize(
    ("command", "original"),
    [
        ("show ospfv3", "Minimum LSA arrival 100 msecs"),
        ("show ospfv3", "bgp 100"),
        ("show ospfv3 1 interface", "Relaying enabled"),
        ("show ospfv3 1 neighbor", "FULL/  -"),
        ("show ospfv3 50 request-list", "Request list size 0"),
        ("show ospfv3 50 flood-list", "Queue length 0"),
        ("show ospfv3 5 graceful-restart", "Graceful Restart helper support"),
        ("show ospfv3 rib redistribution", "via 192.46.1.6"),
        ("show ospfv3 summary-prefix", "Metric <unreachable>"),
        ("show ospfv3 database external", "Prefix Length: 32"),
        ("show ospfv3 database nssa-external", "Forward Address:"),
        ("show ipv6 ospf neighbor summary", "ATTEMPT"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, original: str) -> None:
    """An unrecognized line inside a valid section must surface in the error."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if original in line)
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, output.replace(row, "broken row", 1))


def test_duplicate_neighbor(runtime: Muninn) -> None:
    """Reject a repeated ID on the same interface and address family."""
    command = "show ospfv3 50 neighbor"
    output = _capture(command).replace("Vlan3891", "Vlan3892")
    with pytest.raises(ParseError, match="Duplicate.*Vlan3892"):
        runtime.parse("iosxe", command, output)


def test_repeated_link_state_id(runtime: Muninn) -> None:
    """A different advertising router can use the same link state ID."""
    command = "show ospfv3 database external"
    output = _capture(command).replace("Link State ID: 1", "Link State ID: 0", 1)
    with pytest.raises(ParseError, match="Duplicate.*Link State ID"):
        runtime.parse("iosxe", command, output)
    output = output.replace(
        "Advertising Router: 2.2.2.2", "Advertising Router: 3.3.3.3", 1
    )
    process = runtime.parse("iosxe", command, output)["processes"]["100"]
    assert set(process["address_families"]["ipv4"]["lsas"]["0"]) == {
        "2.2.2.2",
        "3.3.3.3",
    }


def test_redistribution_source(runtime: Muninn) -> None:
    """Keep dotted AS numbers and omit placeholders without losing the next hop."""
    command = "show ospfv3 rib redistribution"
    output = _capture(command).replace(
        "metric 1, tag 200, from bgp 100", "metric N/A, tag -, from bgp 1.101"
    )
    process = runtime.parse("iosxe", command, output)["processes"]["1"]
    routes = process["vrfs"]["red"]["address_families"]["ipv4"]["routes"]
    assert routes["11.1.1.0/24"] == {
        "type": 2,
        "source_protocol": "bgp",
        "source_process_id": "1.101",
        "next_hop": "192.46.1.6",
    }


@pytest.mark.parametrize(
    "command",
    [
        "show ospfv3 1 neighbor",
        "show ospfv3 5 interface",
        "show ipv6 ospf neighbor summary",
    ],
)
def test_cli_boundaries(runtime: Muninn, command: str) -> None:
    """Keep the same data with a prompted echo, CRLF, and trailing prompt."""
    raw = _capture(command)
    output = f"R1# {command}\n{raw}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, output) == runtime.parse(
        "iosxe", command, raw
    )


def test_neighbor_columns(runtime: Muninn) -> None:
    """Preserve interface IDs and role boundaries on sparse and full rows."""
    command = "show ospfv3 50 neighbor"
    output = _capture(command).replace("00:00:33", " " * 8, 1)
    output = output.replace("FULL/DR         ", "PENDING/DROTHER1", 1)
    output = output.replace("4580", "    ").replace("Vlan3891", "\n  Gi1/0/1.4094")
    output = output.replace("Port-channel52.", "Port-channel52\n.")
    process = runtime.parse("iosxe", command, output)["processes"]["50"]
    neighbors = process["address_families"]["ipv6"]["neighbors"]
    assert "Port-channel52.4294967295" in neighbors
    assert neighbors["Vlan3892"]["2.200.33.3"] == {
        "priority": 1,
        "state": "FULL",
        "role": "BDR",
        "interface_id": 4584,
    }
    assert neighbors["GigabitEthernet1/0/1.4094"]["2.200.33.3"] == {
        "priority": 1,
        "state": "PENDING",
        "role": "DROTHER1",
        "dead_time": "00:00:31",
    }


def test_interface_optional_fields(runtime: Muninn) -> None:
    """Keep an adjacency without a cost and distinguish an explicit zero count."""
    command = "show ospfv3 1 interface"
    output = _capture(command).replace("Throughput 100", "Throughput -")
    output = output.replace("Cost: 1 (dynamic)", "Cost: N/A (dynamic)")
    output = output.replace(", cost is 2", "").replace("0/0/7 is up", "0/0/7\n is up")
    process = runtime.parse("iosxe", command, output)["processes"]["1"]
    interfaces = process["instances"]["0"]["interfaces"]
    assert "cost" not in interfaces["vmi1"]
    assert "throughput" not in interfaces["vmi1"]["cost_weights"]
    assert interfaces["vmi1"]["neighbors"] == {"100.100.100.100": {}}
    assert interfaces["GigabitEthernet0/0/7"]["neighbors"] == {}
    assert "neighbors" not in interfaces["vmi2"]


def test_request_list_optional_counts(runtime: Muninn) -> None:
    """A missing size line belongs only to the current neighbor."""
    command = "show ospfv3 50 request-list"
    output = _capture(command).replace("3892 address", "3892\n address")
    output = output.replace(
        "size 0, maximum list size 1", "size --, maximum list size 1"
    )
    output = output.replace("Request list size 0, maximum list size 0", "", 1)
    process = runtime.parse("iosxe", command, output)["processes"]["50"]
    neighbors = process["address_families"]["ipv6"]["neighbors"]
    address = "FE80::3E57:31FF:FE04:6B05"
    assert neighbors["Vlan3892"]["2.200.33.3"] == {
        "address": address,
        "maximum_list_size": 1,
    }
    assert neighbors["Vlan3891"]["2.200.33.3"] == {"address": address}


def test_flood_queue(runtime: Muninn) -> None:
    """Accept blank and unavailable queue lengths on separate interfaces."""
    command = "show ospfv3 50 flood-list"
    output = _capture(command).replace("3892, Queue length 0", "3892,\n Queue length -")
    output = output.replace("3891, Queue length 0", "3891, Queue length")
    process = runtime.parse("iosxe", command, output)["processes"]["50"]
    interfaces = process["address_families"]["ipv6"]["interfaces"]
    assert interfaces["Vlan3892"] == interfaces["Vlan3891"] == {}
    assert interfaces["Vlan3888"] == {"queue_length": 0}


def test_unreported_counts(runtime: Muninn) -> None:
    """Keep independent counts and state words when a count is unavailable."""
    command = "show ipv6 ospf neighbor summary"
    output = _capture(command).replace("ATTEMPT      5", "ATTEMPT      --")
    result = runtime.parse("iosxe", command, output.replace("GR 0", "GR N/A"))
    assert "ATTEMPT" not in result["states"]
    assert result["total_count"] == 31
    assert "undergoing_gr" not in result
    command = "show ospfv3 5 graceful-restart"
    output = _capture(command).replace("is 0", "is -").replace("enabled", "pending")
    process = runtime.parse("iosxe", command, output)["processes"]["5"]
    assert process["address_families"]["ipv6"] == {
        "router_id": "1.1.1.1",
        "helper_enabled": "pending",
    }


def test_process_limits(runtime: Muninn) -> None:
    """Keep the redistribution threshold separate from the LSA threshold."""
    command = "show ospfv3"
    output = (
        _capture(command).replace("10101", "-").replace("arrival 100", "arrival N/A")
    )
    process = runtime.parse("iosxe", command, output)["processes"]["5"]
    family = process["address_families"]["ipv6"]
    assert "redistribution_max_prefixes" not in family
    assert family["redistribution_warning_threshold_pct"] == 75
    assert "min_arrival_ms" not in family["lsa_throttle"]


def test_lsa_placeholders(runtime: Muninn) -> None:
    """Keep LSA identity with unreported numeric fields."""
    command = "show ospfv3 database external"
    output = _capture(command).replace("LS age: 124", "LS age: N/A")
    output = output.replace("External Route Tag: 3300", "External Route Tag: --")
    output = output.replace(
        "Metric Type: 2 (Larger than any link state path)", "Metric Type: -"
    )
    process = runtime.parse("iosxe", command, output)["processes"]["100"]
    lsa = process["address_families"]["ipv4"]["lsas"]["0"]["2.2.2.2"]
    assert (
        not {"ls_age", "metric_type", "metric_type_description", "external_route_tag"}
        & lsa.keys()
    )
    assert lsa["metric"] == 20


@pytest.mark.parametrize("separator", ["", "\n         "])
def test_long_summary_prefix(runtime: Muninn, separator: str) -> None:
    """The metric can abut or wrap below a long prefix."""
    command = "show ospfv3 summary-prefix"
    prefix = "2001:DB8:1234:1122::/96"
    output = _capture(command).replace("10:2::/96           ", prefix + separator)
    process = runtime.parse("iosxe", command, output)["processes"]["10000"]
    prefixes = process["address_families"]["ipv6"]["prefixes"]
    assert prefixes[prefix] == {"metric": "<unreachable>"}


def test_redistribution_interface(runtime: Muninn) -> None:
    """Preserve an interface with a missing gateway or a channel number."""
    command = "show ospfv3 rib redistribution"
    output = _capture(command).replace("via 192.46.1.6", "via -, Gi0/0/1:2", 1)
    output = output.replace("via 192.46.1.6", "via Gi0/0/1:2", 1)
    process = runtime.parse("iosxe", command, output)["processes"]["1"]
    routes = process["vrfs"]["red"]["address_families"]["ipv4"]["routes"]
    for prefix in ("11.1.1.0/24", "14.1.1.0/24"):
        assert routes[prefix]["interface"] == "GigabitEthernet0/0/1:2"
        assert "next_hop" not in routes[prefix]
    with pytest.raises(ParseError, match="via garbage"):
        runtime.parse("iosxe", command, output.replace("via Gi0/0/1:2", "via garbage"))


def test_unproven_nssa_vrf_form(runtime: Muninn) -> None:
    """Only the unscoped capture contains genuine Type-7 advertisements."""
    command = "show ospfv3 database nssa-external"
    vrf_command = command.replace("database", "vrf VRF1 database")
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe", vrf_command, _capture(command).replace(command, vrf_command)
        )
