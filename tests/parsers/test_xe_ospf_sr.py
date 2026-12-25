"""Edge cases from IOS-XE OSPF captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("show ip ospf segment-routing", "State: Created"),
        ("show ip ospf segment-routing global-block", "10.16.2.2         No"),
        ("show ip ospf segment-routing protected-adjacencies", "10.151.22.22"),
        ("show ip ospf segment-routing sid-database", "10.4.1.1/32"),
        ("show ip ospf fast-reroute ti-lfa", "Loopback0"),
        ("show ip ospf rib 13.0.0.2", "Source: 40.0.0.2"),
        ("show ip ospf neighbor summary", "FULL         10"),
        ("show ip ospf database nssa", "Metric: 10"),
        ("show ip ospf rib redistribution", "via Null0"),
    ],
)
def test_unreadable_row(command: str, row: str) -> None:
    """An unreadable row must be visible even between valid rows."""
    output = _capture(command).replace(row, "bad row", 1)
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, output)


@pytest.mark.parametrize("table", ["protected-adjacencies", "sid-database"])
def test_process_heading_only(table: str) -> None:
    """These two captures can end immediately after the process heading."""
    command = f"show ip ospf segment-routing {table}"
    lines = _capture(command).splitlines()
    heading = next(line for line in lines if "OSPF Router" in line)
    for output in (
        heading,
        f"{command}\n{heading}",
        f"PE1# {command}\r\n{heading}\r\nPE1#",
    ):
        with pytest.raises(EmptyOutputError):
            Muninn.parse("iosxe", command, output)


def test_new_state_and_printed_total() -> None:
    """Keep unfamiliar states and the total from the CLI."""
    command = "show ip ospf neighbor summary"
    output = _capture(command).replace("FULL", "RESTART").replace("31", "30")
    result = Muninn.parse("iosxe", command, output)
    assert result["states"]["RESTART"] == 10
    assert result["total_count"] == 30


def test_duplicate_adjacency() -> None:
    """Reject duplicate SIDs even when another interface is printed."""
    output = _capture("show ip ospf 65109 segment-routing adjacency-sid")
    with pytest.raises(ParseError, match="Duplicate.*16"):
        Muninn.parse(
            "iosxe",
            "show ip ospf 65109 segment-routing adjacency-sid",
            output.replace("17       ", "16       "),
        )


def test_missing_labels_and_never_age() -> None:
    """Omit label placeholders and preserve a nonnumeric age."""
    command = "show ip ospf rib 13.0.0.2"
    output = _capture(command).replace("1048578", "N/A").replace("00:06:32", "never")
    result = Muninn.parse("iosxe", command, output)
    topology = result["processes"]["100"]["topologies"]["0"]
    route = topology["routes"]["13.0.0.0/16"]
    assert route["age"] == "never"
    path = route["paths"]["100.5.0.2"]["FiveGigabitEthernet0/0/2"]
    assert "label" not in path
    assert "strict_label" not in path


def test_neighbor_session_and_incomplete_counts() -> None:
    """Keep printed counts through prompts and identify junk after the total."""
    command = "show ip ospf neighbor summary"
    raw = _capture(command).replace("DOWN         0", "IDLE         --")
    raw = raw.replace(" (Undergoing NSF 0)", "")
    result = Muninn.parse("iosxe", command, f"R1> {command}\r\n{raw}\r\nR1>")
    assert result["total_count"] == 31
    assert "IDLE" not in result["states"] and "undergoing_nsf" not in result
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, raw + "\nbad row")


@pytest.mark.parametrize("table", ["protected-adjacencies", "sid-database"])
def test_mixed_processes(table: str) -> None:
    """An empty process must not prevent parsing the following processes."""
    command = f"show ip ospf segment-routing {table}"
    raw = _capture(command)
    body = raw[raw.index("OSPF Router") :]
    header = body.splitlines()[0]
    pid = header.split()[-1].rstrip(")")
    extra = body.replace(f"Process ID {pid}", "Process ID 2")
    empty = header.replace(f"Process ID {pid}", "Process ID 3")
    output = f"R1# {command}\n{empty}\n{body}\n{extra}\nR1#"
    processes = Muninn.parse("iosxe", command, output)["processes"]
    assert processes["3"] == {"router_id": processes[pid]["router_id"]}
    assert processes["2"] == processes[pid]


def test_adjacency_sid_columns() -> None:
    """Retain flags, lost adjacencies, and backup columns independently."""
    command = "show ip ospf 65109 segment-routing adjacency-sid"
    raw = _capture(command)
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command.replace("65109 ", ""), raw.replace("65109 ", ""))
    raw = raw.replace("Gi0/1/2", "TenGigabitEthernet0/1/2\n")
    raw = raw.replace("192.168.154.2       D U", "             D L")
    raw = raw.replace("D U", "D P   10.0.0.9    Gi3", 1).replace("D U", "")
    sids = Muninn.parse("iosxe", command, raw)["processes"]["65109"]["adjacency_sids"]
    assert sids["16"] == {
        "neighbor_id": "10.16.2.2",
        "interface": "TenGigabitEthernet0/1/2",
        "flags": ["D", "L"],
    }
    assert sids["17"]["backup_nexthop"] == "10.0.0.9"
    assert sids["17"]["backup_interface"] == "GigabitEthernet3"
    assert "flags" not in sids["18"]


def test_partial_backups() -> None:
    """A missing next hop or SID leaves the remaining columns intact."""
    command = "show ip ospf segment-routing protected-adjacencies"
    raw = _capture(command).replace("Gi5", "TwentyFiveGigE0/1/1\n")
    raw = raw.replace("20           10.0.0.9", "--                   ")
    raw = raw.replace("10.0.0.13       21", "                 21").replace(
        "10.0.0.9        Gi3\n", "10.0.0.9\n", 1
    )
    raw = raw.replace("22           ", "             ")
    process = Muninn.parse("iosxe", command, raw)["processes"]["65109"]
    links = process["areas"]["8"]["neighbors"]
    assert links["TwentyFiveGigE0/1/1"]["10.151.22.22"] == {
        "address": "10.0.0.25",
        "backup_interface": "GigabitEthernet3",
    }
    assert links["GigabitEthernet4"]["10.151.22.22"] == {
        "adj_sid": 21,
        "backup_nexthop": "10.0.0.9",
    }
    assert "adj_sid" not in links["GigabitEthernet3"]["10.229.11.11"]


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        (
            "1234 segment-routing global-block",
            "16000",
            "     ",
            "1234 areas 3 routers 10.4.1.1 srgb_base",
        ),
        (
            "1234 segment-routing global-block",
            "Label ",
            "",
            "1234 areas 3 routers 10.4.1.1 sid_label",
        ),
        (
            "65109 segment-routing local-block",
            "15000",
            "     ",
            "65109 areas 8 routers 10.4.1.1 srlb_base",
        ),
        (
            "segment-routing sid-database",
            "8        Intra",
            "         Intra",
            "1234 sids 1 10.4.1.1/32 area_id",
        ),
        (
            "segment-routing sid-database",
            "Intra     0",
            "Intra     -",
            "1234 sids 1 10.4.1.1/32 algorithm",
        ),
        ("segment-routing", "MPLS", "    ", "65109 areas 8 Base forwarding"),
        ("segment-routing", "platform 16", "platform --", "65109 max_labels_platform"),
        ("segment-routing", "State: Created", "", "65109 global_block state"),
        (
            "fast-reroute ti-lfa",
            "no       no       no",
            "no                no",
            "65109 areas 8 interfaces Loopback0 sr_enabled",
        ),
        ("fast-reroute ti-lfa", "no          no", "no", "65109 state ti_lfa_enabled"),
        (
            "rib redistribution",
            "metric 20",
            "metric N/A",
            "100 topologies 0 routes 10.20.0.0/24 metric",
        ),
        (
            "rib 13.0.0.2",
            "cost 20",
            "cost --",
            "100 topologies 0 routes 13.0.0.0/16 cost",
        ),
        (
            "1 rib 4.4.4.4",
            "SID: 4",
            "SID: --",
            "1 topologies 0 routes 4.4.4.4/32 sid sid",
        ),
        (
            "database nssa",
            "MTID: 0",
            "MTID: -",
            "1 areas 40 lsas 223.255.0.0 1.1.1.1 mtid",
        ),
    ],
)
def test_unreported_value(command: str, old: str, new: str, path: str) -> None:
    """Removing a value must change only the corresponding field."""
    command = f"show ip ospf {command}"
    raw = _capture(command)
    expected = Muninn.parse("iosxe", command, raw)
    entry = expected["processes"]
    *parents, field = path.split()
    for key in parents:
        entry = entry[key]
    del entry[field]
    assert Muninn.parse("iosxe", command, raw.replace(old, new, 1)) == expected


@pytest.mark.parametrize(
    ("command", "old", "new"),
    [
        ("fast-reroute ti-lfa", "GigabitEthernet0/1/2", "HundredGigabitEthernet0/1/2"),
        ("segment-routing", "Base", "VeryLongTopologyName"),
        ("rib 13.0.0.2", "FiveGigabitEthernet0/0/2,", "FortyGigabitEthernet0/0/2,"),
    ],
)
def test_wrapped_name(command: str, old: str, new: str) -> None:
    """Wrapping a long name leaves its row intact."""
    command = f"show ip ospf {command}"
    raw = _capture(command).replace(old, new).replace(", strict label 1048578", "")
    wrapped = raw.replace(new, new + "\n")
    assert Muninn.parse("iosxe", command, wrapped) == Muninn.parse(
        "iosxe", command, raw
    )


@pytest.mark.parametrize("command", ["database nssa", "database nssa-external"])
def test_routing_bit_line(command: str) -> None:
    """The routing bit line before an LSA doesn't hide it or the next one."""
    text = _capture("show_ip_ospf_database_nssa")
    start = text.index("LS age")
    lsa = text[start:].rstrip()
    bit = "Routing Bit Set on this LSA in topology Base with MTID 0\n  "
    second = lsa.replace("223.255.0.0", "223.254.0.0")
    text = f"{text[:start]}{bit}{lsa}\n\n  {bit}{second}\n"
    result = Muninn().parse("iosxe", f"show ip ospf {command}", text)
    assert set(result["processes"]["1"]["areas"]["40"]["lsas"]) == {
        "223.255.0.0",
        "223.254.0.0",
    }
