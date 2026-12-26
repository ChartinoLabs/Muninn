"""Edge cases for IOS-XE RIB, segment routing, and topology reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_RESOLUTION = "show segment-routing traffic-eng first-hop-resolution"
_MAPPING = "show segment-routing mpls mapping-server ipv4"
_CONNECTED = "show segment-routing mpls connected-prefix-sid-map ipv4"
_LOCAL = _CONNECTED.replace("ipv4", "local ipv4")
_REPLICATION = "show topology detail vrf default ipv4 topo t1"


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show rib client", "OMP TLOC/Network"),
        ("show segment-routing mpls lb lock", "Lock Users"),
        (_LOCAL, "Indx"),
        (_MAPPING, "OSPF Area"),
        (_RESOLUTION, "Repair:"),
        ("show topology", "t1 "),
        (_REPLICATION, "from unicast static"),
        (_REPLICATION, "GigabitEthernet1"),
        ("show topology detail ipv4 topo t1", "ipv4 multicast topology test"),
    ],
)
def test_unreadable_row(command: str, marker: str) -> None:
    """Reject unexpected rows even in empty or optional sections."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse("iosxe", command, output.replace(row, row + "\nunreadable", 1))


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show rib client", "OMP TLOC/Network"),
        (_MAPPING, "OSPF Area"),
        (_RESOLUTION, "Entry: 16106"),
        ("show topology", "t1 "),
        (_REPLICATION, "from unicast static"),
        (_REPLICATION, "GigabitEthernet1"),
    ],
)
def test_duplicate_key(command: str, marker: str) -> None:
    """Reject an exact duplicate instead of silently overwriting it."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match=marker):
        Muninn.parse("iosxe", command, output.replace(row, row + "\n" + row, 1))


def test_remote_sources() -> None:
    """Preserve both advertising routers for one remote prefix."""
    output = _capture(_MAPPING)
    row = next(line for line in output.splitlines() if "OSPF Area" in line)
    output = output.replace(
        row, row + "\n" + row.replace("10.229.11.11", "10.229.11.12")
    )
    maps = Muninn.parse("iosxe", _MAPPING, output)["algorithms"]["ALGO_0"]
    routers = maps["remote_export"]["192.168.111.1/32"]["OSPF"]["8"]
    assert set(routers) == {"10.229.11.11", "10.229.11.12"}


def test_rib_client_handles() -> None:
    """Repeated names can have distinct handles and missing counters."""
    command = "show rib client"
    text = _capture(command).replace("OMP TLOC/Network", "OMP")
    text = text.replace("3          0      0", "3          -      9")
    clients = Muninn.parse("iosxe", command, text)["clients"]
    assert clients["2"]["walkq"] == 0
    assert clients["3"] == {"name": "OMP", "walkq_by_owner": 9}


def test_unresolved_label() -> None:
    """Allow new states on entries without route details."""
    line = next(row for row in _capture(_RESOLUTION).splitlines() if "16106" in row)
    output = line.replace("Unresolved", "Pending")
    result = Muninn.parse("iosxe", _RESOLUTION, output)
    assert result["entries"] == {"16106": {"state": "Pending", "via": "fib"}}


def test_partial_topology() -> None:
    """Keep new states, omit placeholder counts, and expand short interfaces."""
    output = _capture("show topology detail ipv4 multicast topo base")
    output = output.replace("Loopback10", "Lo10").replace("UP", "Admin Down")
    output = output.replace("count = 1", "count = --")
    command = "show topology detail vrf v1 ipv4 multicast topo base"
    result = Muninn.parse("iosxe", command, output)
    families = result["vrfs"]["v1"]["address_families"]
    entry = families["ipv4 multicast"]["topologies"]["base"]
    assert entry["state"] == "Admin Down"
    assert entry["interfaces"]["Loopback10"] == {"operation_state": "Admin Down"}
    assert entry["route_replication"]["state"] == "Enabled"
    assert "internal_lock_count" not in entry
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + " | include UP", output)


def test_vrf_family_filter() -> None:
    """A filtered report may include only one family with no interfaces."""
    output = _capture("show topology detail vrf v1 all").split("\n\n")[0]
    result = Muninn.parse("iosxe", "show topology detail vrf v1 ipv4 all", output)
    families = result["vrfs"]["v1"]["address_families"]
    assert families["ipv4"]["topologies"]["base"]["interfaces"] == {}


@pytest.mark.parametrize(
    ("command", "unsupported"),
    [
        (_RESOLUTION, _RESOLUTION + " label 16106"),
        (_LOCAL, _LOCAL.replace("ipv4", "ipv6")),
        (_MAPPING, _MAPPING.replace("ipv4", "ipv6")),
    ],
)
def test_uncaptured_forms(command: str, unsupported: str) -> None:
    """Only register the command forms demonstrated by the CLI output."""
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", unsupported, _capture(command))


def test_connected_map_source_compatibility() -> None:
    """The released map accepts source identifiers even when they look unset."""
    text = _capture(_CONNECTED).replace("OSPF Area 8", "OSPF Area -")
    maps = Muninn.parse("iosxe", _CONNECTED, text)["algorithms"]["ALGO_0"]
    assert "10.4.1.1" in maps["protocol_advertisements"]["10.4.1.1/32"]["OSPF"]["-"]


@pytest.mark.parametrize("placeholder", ["--", "not set"])
def test_shifted_sid(placeholder: str) -> None:
    """The blank Flags column stays blank when a placeholder shifts SRGB."""
    text = _capture(_MAPPING).replace("5001", placeholder)
    maps = Muninn.parse("iosxe", _MAPPING, text)["algorithms"]["ALGO_0"]
    source = maps["remote_export"]["192.168.111.1/32"]["OSPF"]["8"]
    expected = {"type": "Indx", "range": 1, "srgb": "Y"}
    assert source["10.229.11.11"] == expected
    text = _capture(_LOCAL).replace("1 Indx", placeholder + " Indx")
    maps = Muninn.parse("iosxe", _LOCAL, text)["algorithms"]["ALGO_0"]
    assert maps["connected"]["10.4.1.1/32"] == expected


def test_sparse_rib_clients() -> None:
    """Preserve empty counter positions, wrapped names, and numeric suffixes."""
    command = "show rib client"
    text = _capture(command).replace("NAT_ROUTE", "CLIENT 12")
    text = text.replace("1          0      0", "1                 9")
    text = text.replace("2          0      0", "2          8")
    text = text.replace("OMP TLOC/Network       ", "X" * 23)
    text = text.replace("IP Static Route        ", "Y" * 36 + "\n" + " " * 23)
    clients = Muninn.parse("iosxe", command, text)["clients"]
    assert clients["1"] == {"name": "CLIENT 12", "walkq_by_owner": 9}
    assert clients["2"] == {"name": "OMP", "walkq": 8}
    assert clients["3"]["name"] == "X" * 23
    assert clients["4"]["name"] == "Y" * 36
    with pytest.raises(ParseError, match="App Route"):
        Muninn.parse("iosxe", command, text.replace("6          0", "6          0 7"))


def test_blank_lock_bound() -> None:
    """Keep the printed end of an incomplete range."""
    command = "show segment-routing mpls gb lock"
    text = _capture(command).replace("9000", "    ")
    result = Muninn.parse("iosxe", command, text)
    assert result["max_label"] == 10000 and "min_label" not in result


def test_partial_hops() -> None:
    """Keep labels and wrapped interfaces with the correct hop."""
    text = _capture(_RESOLUTION).replace("Et1/2", "", 1).replace("20444", "", 1)
    text = text.replace("MP6", "\n    TenGigabitEthernet1/0/12", 1)
    route = Muninn.parse("iosxe", _RESOLUTION, text)["entries"]["26"]["route_entry"]
    assert route["primary"] == {"next_hop": "1.2.3.4", "labels": "pop (implicit-null)"}
    assert route["repair"] == {
        "next_hop": "110.1.1.4",
        "interface": "TenGigabitEthernet1/0/12",
    }


def test_topology_columns() -> None:
    """Read adjacent fields and a wrapped topology with no state."""
    text = _capture("show topology").replace("base".ljust(33), "A" * 33, 1)
    text = text.replace("default".ljust(33), "B" * 33, 1)
    text = text.replace("t1", "T" * 40 + "\n  ").replace(
        "default                          UP", "default", 1
    )
    result = Muninn.parse("iosxe", "show topology", text)["vrfs"]
    assert result["B" * 33]["address_families"]["ipv4"]["topologies"]["A" * 33] == {
        "state": "UP"
    }
    assert result["default"]["address_families"]["ipv4"]["topologies"]["T" * 40] == {}
    with pytest.raises(ParseError, match="ipv6"):
        Muninn.parse("iosxe", "show topology", text.replace("foo", "   ", 1))


def test_sparse_topology_detail() -> None:
    """Omit missing process and interface states on wrapped detail rows."""
    text = _capture(_REPLICATION).replace("ospf 11", "ospf not set")
    text = text.replace(
        "GigabitEthernet1, operation state: UP", "Gi1,\n  operation state:"
    )
    result = Muninn.parse("iosxe", _REPLICATION, text)["vrfs"]["default"]
    entry = result["address_families"]["ipv4"]["topologies"]["t1"]
    assert entry["interfaces"]["GigabitEthernet1"] == {}
    assert "process_id" not in entry["route_replication"]["sources"][1]


def test_missing_event_mask() -> None:
    """An unset event mask leaves the queue state intact."""
    command = "show topology detail vrf Foo-VRF-123 ipv6 topo Foo"
    text = _capture(command).replace("0xab", "not set")
    result = Muninn.parse("iosxe", command, text)["vrfs"]["Foo-VRF-123"]
    entry = result["address_families"]["ipv6"]["topologies"]["Foo"]
    assert "events" not in entry and entry["event_queue"] == "not empty"
