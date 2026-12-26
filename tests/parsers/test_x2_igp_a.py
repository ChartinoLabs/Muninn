"""Edge cases for IOS-XE IGP and performance measurement commands."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    directory = _FIXTURES / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show bfd summary host",
        "show clns is-neighbors detail",
        "show isis adjacency stagger detail",
        "show isis rib redistribution",
        "show isis node locators",
        "show isis node level-1",
        "show isis ipv6 microloop-avoidance",
        "show isis ipv6 fast-reroute ti-lfa fwd-ids",
        "show lslib producer all lscache links detail",
        "show ip ospf database opaque-area self-originate",
        "show ospfv3 vrf 2 neighbor",
        "show ospfv3 50 retransmission-list",
        "show ospfv3 5 statistic detail",
        "show ospfv3 5 events",
        "show ospfv3 database database-summary detail",
        "show performance-measurement paths",
        "show performance-measurement responder counters interface",
        "show performance-measurement responder interfaces",
        "show performance-measurement responder summary",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """No partial results after an unreadable data row."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row\n")


def test_down_adjacency(runtime: Muninn) -> None:
    """A down adjacency need not have any of the detail lines."""
    command = "show clns is-neighbors detail"
    output = _capture(command).split("Area Address(es)", 1)[0].replace("Up ", "Down ")
    result = runtime.parse("iosxe", command, output)
    neighbor = result["tags"]["test"]["R2_xr"]
    entry = neighbor["interfaces"]["GigabitEthernet2.115"]["adjacencies"]["L1L2"]
    assert entry["state"] == "Down"
    assert "uptime" not in entry


def test_duplicate_host(runtime: Muninn) -> None:
    """A second row for the same host cannot overwrite the first."""
    command = "show bfd summary host"
    with pytest.raises(ParseError, match="Software"):
        runtime.parse(
            "iosxe", command, _capture(command).replace("Hardware", "Software")
        )


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show clns is-neighbors detail", "R2_xr"),
        ("show isis ipv6 fast-reroute ti-lfa fwd-ids", "SRv6-Fwd-Id:"),
    ],
)
def test_only_headings(runtime: Muninn, command: str, marker: str) -> None:
    """A heading-only reply has no entries to parse."""
    raw = _capture(command).split(marker, 1)[0].strip().removeprefix(command)
    for output in (raw, f"R1#{command}\r\n{raw}\r\nR1#"):
        with pytest.raises(EmptyOutputError):
            runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    ("command", "filtered"),
    [
        ("show isis node level-1", "show isis node"),
        ("show isis adjacency stagger detail", "show isis adjacency stagger"),
        ("show isis adjacency stagger all", "show isis adjacency stagger"),
        (
            "show isis ipv6 fast-reroute ti-lfa fwd-ids",
            "show isis ipv6 fast-reroute ti-lfa fwd-ids 25165861",
        ),
        (
            "show performance-measurement responder interfaces",
            "show performance-measurement responder interfaces name Ethernet0/1",
        ),
        (
            "show performance-measurement responder counters interface",
            "show performance-measurement responder counters interfaces name Et0/1",
        ),
    ],
)
def test_filtered_form(runtime: Muninn, command: str, filtered: str) -> None:
    """Argument forms use the same parser for printed entries."""
    output = _capture(command)
    assert runtime.parse("iosxe", filtered, output) == runtime.parse(
        "iosxe", command, output
    )


def test_router_database_compatibility(runtime: Muninn) -> None:
    """Keep accepting unrecognized lines in the released database parser."""
    command = "show ip ospf database router"
    raw = _capture(command)
    edited = raw.replace("Options:", "Extra LSA field\nOptions:")
    edited = edited.replace(
        "Link connected to:", "Extra link field\nLink connected to:"
    )
    assert runtime.parse("iosxe", command, "banner\n" + edited) == runtime.parse(
        "iosxe", command, raw
    )


def test_bad_capability(runtime: Muninn) -> None:
    """Reject malformed rows inside a capability list."""
    command = "show ip ospf database opaque-area self-originate"
    output = _capture(command).replace("Stub Router Support", "broken row")
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, output)


def test_sparse_adjacency_sids(runtime: Muninn) -> None:
    """Keep the label key even when both optional counters are unavailable."""
    command = "show ip ospf database opaque-area self-originate"
    output = (
        _capture(command)
        .replace("MTID   : 0", "MTID   : -")
        .replace("Weight : 0", "Weight : -")
    )
    proc = runtime.parse("iosxe", command, output)["processes"]["100"]
    area = proc["sections"]["Type-10 Opaque Area"]["areas"]["0"]
    link = area["lsas"]["8.0.0.21"]["1.1.1.1"]["tlvs"]["Extended Link"]
    assert set(link["sub_tlvs"]["Adj SID"]["adjacency_sids"]) == {"17", "19"}


def test_placeholder_with_units(runtime: Muninn) -> None:
    """Omit unavailable rates and timers even if their units remain."""
    command = "show performance-measurement responder interfaces"
    output = (
        _capture(command)
        .replace("3595 sec", "N/A sec")
        .replace("0 pkts/sec", "- pkts/sec")
    )
    interface = runtime.parse("iosxe", command, output)["interfaces"]["Ethernet0/1"]
    assert "current_rate_pps" not in interface
    assert "cleanup_time_remaining_seconds" not in interface
    assert interface["loss_color_inact_remain_seconds"] == 1006


@pytest.mark.parametrize("name", ["abcdefghijklmnop", "long-wrapped-neighbor\n"])
def test_sparse_clns(runtime: Muninn, name: str) -> None:
    """Keep the circuit ID after a wrapped or full system ID and a blank priority."""
    command = "show clns is-neighbors detail"
    raw = _capture(command).replace("R2_xr           ", name)
    output = raw.replace("64/64", "     ", 1).replace("Phase V", "", 1)
    neighbor = runtime.parse("iosxe", command, output)["tags"]["test"][name.strip()]
    adj = neighbor["interfaces"]["GigabitEthernet2.115"]["adjacencies"]["L1L2"]
    assert adj["circuit_id"] == "R1_xe.01"
    assert "priority" not in adj and "format" not in adj


def test_split_priority(runtime: Muninn) -> None:
    """A split priority stays intact with no trailing format."""
    command = "show clns is-neighbors detail"
    raw = (_FIXTURES / command.replace(" ", "_") / "002_untagged/input.txt").read_text()
    result = runtime.parse("iosxe", command, raw.replace("Phase V", ""))
    interfaces = result["neighbors"]["CIP-DC1-FIS-01"]["interfaces"]
    adj = interfaces["GigabitEthernet1/0/3"]["adjacencies"]["L1L2"]
    assert adj["priority"] == "0/0" and adj["circuit_id"] == "1F"
    assert "format" not in adj


def test_blank_clns_circuit(runtime: Muninn) -> None:
    """Keep both words of the format when the circuit ID is absent."""
    command = "show clns is-neighbors detail"
    output = _capture(command).replace("R1_xe.01", " " * 8)
    neighbor = runtime.parse("iosxe", command, output)["tags"]["test"]["R2_xr"]
    adj = neighbor["interfaces"]["GigabitEthernet2.115"]["adjacencies"]["L1L2"]
    assert adj["format"] == "Phase V" and "circuit_id" not in adj


def test_sparse_counts(runtime: Muninn) -> None:
    """Keep the available counts on a short host row."""
    command = "show bfd summary host"
    raw = (
        _capture(command)
        .replace("Software 3 3 0", "Software 3 3")
        .replace("Hardware 0 0 0", "Hardware 3   1")
    )
    result = runtime.parse("iosxe", command, raw)
    assert result["hosts"]["Software"] == {"session": 3, "up": 3}
    assert result["hosts"]["Hardware"] == {"session": 3, "down": 1}


def test_blank_delay(runtime: Muninn) -> None:
    """Preserve running flags after an empty delay column."""
    command = "show isis ipv6 microloop-avoidance"
    raw = _capture(command).replace("5000", "    ")
    row = runtime.parse("iosxe", command, raw)["tags"]["1"]["0"]
    assert "delay" not in row and row["running_l2"] is True
    raw = raw.replace("FALSE/TRUE", "N/A")
    assert runtime.parse("iosxe", command, raw)["tags"]["1"]["0"] == {
        "state": "Segment-Routing"
    }


def test_blank_summary_counter(runtime: Muninn) -> None:
    """Leave the Maxage count in place when Delete is blank."""
    command = "show ospfv3 database database-summary detail"
    raw = _capture(command).replace("1        0        0", "1                 2", 1)
    proc = runtime.parse("iosxe", command, raw)["processes"]["5"]
    router = proc["address_families"]["ipv4"]["routers"]["100.1.1.1"]
    assert router["lsa_types"]["Router"] == {"count": 1, "maxage": 2}


def test_spf_times(runtime: Muninn) -> None:
    """Keep the timing columns aligned and omit unavailable execution counts."""
    command = "show ospfv3 5 statistic detail"
    raw = _capture(command).replace("1 times", "- times")
    raw = raw.replace("0      0      0      0", "       2             4", 1)
    proc = runtime.parse("iosxe", command, raw)["processes"]["5"]
    area = proc["address_families"]["ipv6"]["areas"]["0"]
    assert "spf_executions" not in area
    times = area["spf"]["1"]["calculation_time_ms"]
    assert "spt" not in times and times["prefix"] == 2
    assert "d_int" not in times and times["sum"] == 4


def test_wrapped_forwarding_entry(runtime: Muninn) -> None:
    """Unwrap the next hop and omit unavailable indexes, depths, and counts."""
    command = "show isis ipv6 fast-reroute ti-lfa fwd-ids"
    raw = _capture(command).replace(" GigabitEthernet3.1 (15)", "\n Gi3.1 (-)")
    raw = raw.replace("count: 1", "count: --").replace("MSD SL:16", "MSD SL:N/A")
    entry = runtime.parse("iosxe", command, raw)["tags"]["1"]["25165861"]
    assert entry["interface"] == "GigabitEthernet3.1" and "interface_index" not in entry
    assert "sid_count" not in entry["compressed"]
    assert entry["compressed"]["sids"]["1"] == {"sid": "F:1:2::", "end_pop": 16}


@pytest.mark.parametrize(
    ("command", "old", "new", "field"),
    [
        ("show isis node locators", "Index 1,", "Index -,", "index"),
        (
            "show isis rib redistribution",
            "prefix-metric: 0",
            "prefix-metric: -",
            "prefix_metric",
        ),
        ("show ospfv3 5 events", "50ms", "N/Ams", "wait_interval_ms"),
        (
            "show ip ospf database opaque-area self-originate",
            "Delay Minimum: 10",
            "Delay Minimum: -",
            "delay_minimum_us",
        ),
        (
            "show lslib producer all lscache links detail",
            "Min-delay (us): 18",
            "Min-delay (us): --",
            "min_delay_us",
        ),
    ],
)
def test_missing_number(
    runtime: Muninn, command: str, old: str, new: str, field: str
) -> None:
    """A placeholder omits just the unavailable measurement."""

    def count(data: object) -> int:
        if not isinstance(data, dict):
            return 0
        return int(field in data) + sum(count(v) for v in data.values())

    raw = _capture(command)
    before = runtime.parse("iosxe", command, raw)
    after = runtime.parse("iosxe", command, raw.replace(old, new, 1))
    assert count(after) == count(before) - 1
