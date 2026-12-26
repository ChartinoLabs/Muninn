"""Junos OSPF edge cases based on captured output."""

from pathlib import Path

import pytest

from muninn import OS, Muninn, ParseError

_ROOT = Path(__file__).parent / "juniper_junos"


def _capture(command: str) -> str:
    folder = _ROOT / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show ospf interface",
        "show ospf neighbor detail",
        "show ospf3 neighbor instance all",
        "show ospf overview",
        "show ospf database summary",
        "show ospf3 database network detail",
        "show ospf route brief",
        "show ospf statistics",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """A malformed row after valid output cannot disappear."""
    output = _capture(command) + "\nunreadable data row"
    with pytest.raises(ParseError, match="unreadable data row"):
        runtime.parse(OS.JUNIPER_JUNOS, command, output)


@pytest.mark.parametrize("timer", ["-", "not set"])
def test_down_neighbor(runtime: Muninn, timer: str) -> None:
    """A down neighbor can lack detail lines and a dead timer."""
    output = _capture("show ospf neighbor detail").split("Area")[0]
    output = output.replace("Full", "Down").replace("39", timer)
    result = runtime.parse(
        OS.JUNIPER_JUNOS,
        "show ospf neighbor detail",
        "{master}\n" + output + "\n{primary:node0}",
    )
    neighbor = result["neighbors"]["10.189.5.94"]
    assert neighbor["state"] == "Down"
    assert "dead_time" not in neighbor
    assert "up" not in neighbor


def test_duplicate_lsa(runtime: Muninn) -> None:
    """An exact duplicate in the same area must fail."""
    command = "show ospf database"
    output = _capture(command)
    first = next(line for line in output.splitlines() if "Router" in line)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            OS.JUNIPER_JUNOS, command, output.replace(first, first + "\n" + first)
        )


def test_prompt_and_sparse_interface(runtime: Muninn) -> None:
    """A wrapped interface can omit the DR and the trailing count."""
    command = "show ospf interface brief"
    output = _capture(command).strip().replace("ge-0/0/2.0", "long-name-0/0/2.12345\n")
    output = output.replace("BDR     ", "Idle    ").replace("10.16.2.2", " " * 9)
    output = "admin@edge> " + output.removesuffix("5") + "\n{master}\nadmin@edge>"
    result = runtime.parse(OS.JUNIPER_JUNOS, command, output.replace("\n", "\r\n"))
    entry = result["interfaces"]["long-name-0/0/2.12345"]
    assert entry["state"] == "Idle"
    assert entry["bdr_id"] == "10.64.4.4"
    assert "dr_id" not in entry and "neighbors" not in entry


def test_interface_value_placeholders(runtime: Muninn) -> None:
    """A full interface name can touch the state, with unavailable costs below."""
    command = "show ospf interface detail"
    name = "long-interface-0/1.0"
    output = _capture(command).replace("ge-0/0/0.0          PtToPt", name + "NewState")
    output = output.replace("Cost: 50", "Cost: N/A").replace("MTU: 500", "MTU: --")
    row = runtime.parse(OS.JUNIPER_JUNOS, command, output)["interfaces"][name]
    assert row["state"] == "NewState" and "mtu" not in row and "cost" not in row
    assert row["topologies"]["default"] == {"topology_id": "0"}


def test_parallel_neighbors(runtime: Muninn) -> None:
    """Two links to one OSPF3 router retain separate timers and addresses."""
    command = "show ospf3 neighbor detail"
    output = _capture(command).replace("10.169.14.240", "10.189.5.253")
    output = output.replace("128     34", "        34").replace("128     31", "128")
    output = output.replace("Index 2", "Index -")
    output = output.replace("ge-0/0/0.0             ", "long-interface-0/1.0000")
    output = output.replace("ge-0/0/1.0", "very-long-interface-0/1.1234\n")
    links = runtime.parse(OS.JUNIPER_JUNOS, command, output)["neighbors"][
        "10.189.5.253"
    ]
    first = links["long-interface-0/1.0000"]
    second = links["very-long-interface-0/1.1234"]
    assert first["dead_time"] == 34 and "priority" not in first
    assert "interface_index" not in first and first["state"] == "Full"
    assert second["priority"] == 128 and "dead_time" not in second
    assert first["neighbor_address"] != second["neighbor_address"]


def test_empty_realm(runtime: Muninn) -> None:
    """A second realm cannot silently displace an empty first one."""
    command = "show ospf3 neighbor instance all"
    output = _capture(command).replace("Realm:", "Realm: other\nRealm:")
    with pytest.raises(ParseError, match="No OSPF neighbors"):
        runtime.parse(OS.JUNIPER_JUNOS, command, output)


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("show ospf3 database network detail", "Attached router 10.69.198.249"),
        ("show ospf3 overview", "AS boundary router"),
        ("show ospf overview", "Traffic engineering"),
    ],
)
def test_duplicate_detail(runtime: Muninn, command: str, row: str) -> None:
    """Repeated detail rows must raise even for flags and lists."""
    output = _capture(command)
    if row == "Traffic engineering":
        output = output.replace("Instance: master", "Instance: master\n" + row)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(OS.JUNIPER_JUNOS, command, output.replace(row, row + "\n" + row))


def test_unavailable_counts(runtime: Muninn) -> None:
    """A missing counter does not suppress or shift other values."""
    command = "show ospf statistics"
    output = _capture(command).replace("6202169", "--").replace("203656", "-")
    result = runtime.parse(OS.JUNIPER_JUNOS, command, output)
    hello = result["packets"]["Hello"]
    assert "total_sent" not in hello and hello["total_received"] == 5703920
    assert result["counters"]["DBDs retransmitted"] == {"last_5_seconds": 0}

    command = "show ospf database summary"
    output = _capture(command).replace("12 Router", "- Router")
    area = runtime.parse(OS.JUNIPER_JUNOS, command, output)["areas"]["0.0.0.8"]
    assert "Router" not in area and area["Network"] == 2

    command = "show ospf overview"
    output = _capture(command).replace("runs: 2", "runs: N/A").replace("5 sec", "- sec")
    instance = runtime.parse(OS.JUNIPER_JUNOS, command, output)["instances"]["master"]
    topology = instance["topologies"]["default"]
    assert "full_spf_runs" not in topology and "spf_holddown_seconds" not in topology
    assert topology["spf_rapid_runs"] == 3


def test_sparse_database(runtime: Muninn) -> None:
    """Distinguish a missing checksum from a missing option in adjacent LSAs."""
    command = "show ospf database"
    output = _capture(command).replace("61  0x22", "--      ", 1)
    output = output.replace("0xa1c", "     ", 1)
    area = runtime.parse(OS.JUNIPER_JUNOS, command, output)["areas"]["0.0.0.8"]
    first = area["lsas"]["Router"]["10.36.3.3"]["10.36.3.3"]
    second = area["lsas"]["Router"]["10.100.5.5"]["10.100.5.5"]
    assert (
        first["checksum"] == "0xa127" and "options" not in first and "age" not in first
    )
    assert second["options"] == "0x22" and "checksum" not in second


def test_wrapped_route(runtime: Muninn) -> None:
    """Keep a continuation hop that has no address and omit unavailable metrics."""
    command = "show ospf route 10.135.0.0/24"
    output = _capture(command.replace("/", "_")).replace("/24 ", "/24\n")
    output = output.replace("2 ge-", "- ge-").replace("10.0.0.2", "")
    output = output.replace("ge-0/0/0.11   ", "ge-0/0/0.12345")
    table = runtime.parse(OS.JUNIPER_JUNOS, command, output)["topologies"]["default"]
    route = table["routes"]["10.135.0.0/24"]["IP"]
    assert "metric" not in route
    assert route["next_hops"][0] == {
        "interface": "ge-0/0/0.12345",
        "address": "10.0.1.2",
    }
    assert route["next_hops"][1] == {"interface": "ge-0/0/4.0"}


def test_missing_database_metrics(runtime: Muninn) -> None:
    """Missing metrics still leave the matching link and node in place."""
    command = "show ospf3 database extensive"
    output = (
        _capture(command)
        .replace("Metric 5", "Metric -", 1)
        .replace("Metric: 5", "Metric: --", 1)
    )
    area = runtime.parse(OS.JUNIPER_JUNOS, command, output)["areas"]["0.0.0.8"]
    router = area["lsas"]["Router"]["0.0.0.0"]["10.34.2.250"]
    assert "metric" not in router["interface_links"]["2"]
    assert "metric" not in router["nodes"]["10.34.2.251"]
    assert router["interface_links"]["3"]["metric"] == 100


def test_late_prefix_count(runtime: Muninn) -> None:
    """An inconsistent zero count cannot erase prefixes already read."""
    command = "show ospf3 database extensive"
    output = _capture(command).replace("Prefix-count 3", "", 1)
    output = output.replace(
        "Prefix-options 0x0, Metric 5",
        "Prefix-options 0x0, Metric 5\nPrefix-count 0",
        1,
    )
    with pytest.raises(ParseError, match="Prefix-count 0"):
        runtime.parse(OS.JUNIPER_JUNOS, command, output)
