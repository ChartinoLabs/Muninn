"""Junos routing edge cases derived from the CLI captures."""

from pathlib import Path
from typing import Any

import pytest

from muninn import Muninn, ParseError

_OS = "juniper_junos"
_INSTANCE = "show bgp summary instance VRF-TEST001"


def _capture(command: str) -> str:
    folder = Path(__file__).parent / _OS / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show bgp group brief",
        "show bgp group detail",
        "show bgp group summary",
        _INSTANCE,
        "show krt state",
        "show pfe route summary",
        "show pfe statistics ip icmp",
        "show route table inet.3",
        "show route extensive",
        "show route receive-protocol bgp 10.189.5.253",
        "show route receive-protocol bgp 10.64.4.4 extensive",
        "show route instance detail",
        "show route instance NF-TEST",
        "show route forwarding-table label 16",
        "show route forwarding-table summary",
        "show ted database 10.34.2.250",
    ],
)
def test_section_boundaries(runtime: Muninn, command: str) -> None:
    """Ignore Junos prompts and identify unreadable rows in populated sections."""
    output = _capture(command)
    terminal = f"{{master}}\n{output}\n{{primary:node0}}"
    assert runtime.parse(_OS, command, terminal) == runtime.parse(_OS, command, output)
    row = "192.0.2.2 bad-row" if command == _INSTANCE else "bad-row"
    with pytest.raises(ParseError, match="ValueError: .*bad-row"):
        runtime.parse(_OS, command, output + "\n" + row)


def test_down_peer(runtime: Muninn) -> None:
    """Keep dotted AS numbers and down states without inventing peer RIBs."""
    output = _capture(_INSTANCE).split("  VRF-TEST001.inet.0:")[0]
    output = output.replace("65001", "1.101").replace("4:05 Establ", "never Idle")
    output = output.replace("Down peers: 0", "Down peers: 1")
    peer = runtime.parse(_OS, _INSTANCE, output)["neighbors"]["192.168.1.2"]
    assert peer["peer_as"] == "1.101"
    assert peer["last_up_down"] == "never"
    assert peer["state"] == "Idle"
    assert "ribs" not in peer


def test_duplicate_peer(runtime: Muninn) -> None:
    """Reject a second peer with the same address in one group."""
    command = "show bgp group brief"
    output = _capture(command).replace("10.189.5.243", "10.189.5.245")
    with pytest.raises(ParseError, match="Duplicate.*10.189.5.245"):
        runtime.parse(_OS, command, output)


def test_peer_paths(runtime: Muninn) -> None:
    """Retain different AS paths for a prefix and reject identical rows."""
    command = "show route receive-protocol bgp 10.64.4.4 192.168.225.0"
    output = _capture(command).rstrip()
    row = output.splitlines()[-1]
    result = runtime.parse(_OS, command, output + "\n" + row.replace("200000", "1.10"))
    routes = result["inet.0"]["prefixes"]["192.168.225.0/24"]["routes"]
    assert [r["as_path"] for r in routes] == ["200000 4 5 6 I", "1.10 4 5 6 I"]
    assert all("med" not in r and r["local_preference"] == 100 for r in routes)
    with pytest.raises(ParseError, match="Duplicate.*192.168.225.0"):
        runtime.parse(_OS, command, output + "\n" + row)


@pytest.mark.parametrize(
    "command",
    [
        "show route protocol static table inet.0 extensive",
        "show route protocol static table inet.0 extensive 10.16.2.2",
    ],
)
def test_extensive_filters(runtime: Muninn, command: str) -> None:
    """Resolve alternative positions for the protocol, table, and prefix filters."""
    source = "show route protocol static extensive"
    output = _capture(source).replace(source, command).replace("Static", "Other")
    prefix = runtime.parse(_OS, command, output)["inet.0"]["prefixes"]["10.16.2.2/32"]
    assert prefix["routes"][0]["protocol"] == "Other"


def test_partial_peer_table(runtime: Muninn) -> None:
    """Leave unreported group counters and timer values out."""
    command = "show bgp group detail"
    output = _capture(command).replace(
        "Accepted prefixes:            682", "Accepted prefixes: -", 1
    )
    result = runtime.parse(_OS, command, output)
    peer = result["groups"]["Genie"]["neighbors"]["10.189.5.253"]
    assert "route_queue_timer" not in peer
    assert "accepted" not in peer["ribs"]["inet.0"]
    assert peer["ribs"]["inet.0"]["advertised"] == 682


@pytest.mark.parametrize("command", ["show route", "show bgp summary"])
def test_released_commands(runtime: Muninn, command: str) -> None:
    """The released parsers tolerate unrelated lines and retain their field types."""
    output = _capture(command)
    result = runtime.parse(_OS, command, output + "\nunsupported detail")
    assert result == runtime.parse(_OS, command, output)
    if command == "show bgp summary":
        assert result["neighbors"]["10.49.216.179"]["peer_as"] == 65171


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        (
            "show krt state",
            "MPLS        Adds: 0",
            "MPLS        Adds: -",
            "general_state queues MPLS adds",
        ),
        ("show krt state", "next scan: 58", "next scan: N/A", "routing_socket_lossage"),
        ("show pfe statistics ip icmp", "246259", "-", "statistics requests"),
        ("show pfe statistics ip icmp", "0 runts", "", "errors runts"),
        ("show pfe route summary", "132156", "--", "slots 0 IPv4 Default size_b"),
        (
            "show route forwarding-table label 16",
            "578",
            "-",
            "default.mpls MPLS destinations 16 index",
        ),
        (
            "show route forwarding-table summary",
            "918",
            "-",
            "default.inet Internet route_counts user",
        ),
        (
            "show route instance NF-TEST",
            "106/0/0",
            "-/0/0",
            "routing_instances NF-TEST tables NF-TEST.inet.0 active_routes",
        ),
        (
            "show route instance detail",
            "1615",
            "-",
            "routing_instances master tables inet.0 total_routes",
        ),
        (
            "show bgp group brief",
            "Holdtime: 0",
            "Holdtime: N/A",
            "groups Genie holdtime",
        ),
        (
            "show bgp group summary",
            "0/682/682/0",
            "0/-/682/0",
            "groups hktGCS002 ribs inet.0 received",
        ),
        (
            _INSTANCE,
            "0/0/0/0",
            "0/0/-/0",
            "neighbors 192.168.1.2 ribs VRF-TEST001.inet.0 accepted",
        ),
        (_INSTANCE, " 10 ", " -- ", "neighbors 192.168.1.2 in_pkt"),
        (
            "show route table inet.3",
            "metric 110",
            "metric --",
            "inet.3 prefixes 10.64.4.4/32 routes 0 metric",
        ),
        (
            "show route table inet.3",
            "02:30:55",
            "-",
            "inet.3 prefixes 10.64.4.4/32 routes 0 age",
        ),
        (
            "show route extensive",
            "Metric: 101",
            "Metric: --",
            "inet.0 prefixes 0.0.0.0/0 routes 0 metric",
        ),
        (
            "show route extensive",
            "929 destinations",
            "- destinations",
            "inet.0 destinations",
        ),
        ("show ted database 10.34.2.250", "1876", "-", "nodes 10.34.2.250 age_secs"),
    ],
)
def test_missing_values(
    runtime: Muninn, command: str, old: str, new: str, path: str
) -> None:
    """Remove only the affected field, retaining adjacent values."""
    output = _capture(command)
    expected = runtime.parse(_OS, command, output)
    entry: Any = expected
    *parents, key = path.split()
    for field in parents:
        entry = entry[int(field) if isinstance(entry, list) else field]
    del entry[key]
    assert runtime.parse(_OS, command, output.replace(old, new, 1)) == expected


@pytest.mark.parametrize(
    ("command", "name"),
    [
        ("show bgp group summary", "hktGCS002"),
        ("show bgp group detail", "Genie"),
        ("show route instance NF-TEST", "NF-TEST"),
        (_INSTANCE, "192.168.1.2"),
    ],
)
def test_wrapped_column(runtime: Muninn, command: str, name: str) -> None:
    """Join a wrapped identifier without consuming the following row."""
    output = _capture(command)
    assert runtime.parse(
        _OS, command, output.replace(name, name + "\n", 1)
    ) == runtime.parse(_OS, command, output)


def test_parallel_links(runtime: Muninn) -> None:
    """Keep both local links to the same TED neighbor."""
    command = "show ted database 10.34.2.250"
    output = (
        _capture(command)
        .replace("10.34.3.252", "10.169.14.240")
        .replace("index: 333", "index: -")
    )
    node = runtime.parse(_OS, command, output)["nodes"]["10.34.2.250"]
    links = node["links"]["10.169.14.240"]
    assert links["192.168.145.217"]["local_interface_index"] == 337
    assert "local_interface_index" not in links["10.169.14.158"]


def test_peer_metric_columns(runtime: Muninn) -> None:
    """Long hops and missing MEDs leave local preference and AS path intact."""
    command = "show route receive-protocol bgp 10.189.5.253"
    output = _capture(command).replace("12003", "--", 1)
    prefix = runtime.parse(_OS, command, output)["inet.0"]["prefixes"]["10.220.0.0/16"]
    assert prefix["routes"] == [
        {
            "next_hop": "10.189.5.253",
            "local_preference": 120,
            "as_path": "(65151 65000) I",
        }
    ]
    command = "show route receive-protocol bgp 2001_db8_7fc5_ca45__4"
    hop = "2001:db8:7fc5:ca45:abcd:ef11:2222:4444"
    output = _capture(command).replace("2001:db8:7fc5:ca45::4     2", hop + "     2", 1)
    table = runtime.parse(_OS, command.replace("_", ":"), output)["inet6.0"]
    assert table["prefixes"]["2001:db8:7fc5:ca45::1/128"]["routes"] == [
        {"next_hop": hop, "med": 2, "local_preference": 100, "as_path": "I"}
    ]


def test_optional_status(runtime: Muninn) -> None:
    """Keep a path without its status, and a second path with a new status."""
    cmd = "show route receive-protocol bgp 10.64.4.4 extensive"
    output = _capture(cmd).replace("Accepted", "", 1)
    before, after = output.split("10.64.4.4/32", 1)
    output = (
        before
        + "Policy-Held\n"
        + before[before.index("Nexthop:") :].replace("100", "200")
        + "10.64.4.4/32"
        + after
    )
    routes = runtime.parse(_OS, cmd, output)["inet.0"]["prefixes"]["10.1.0.0/24"][
        "routes"
    ]
    assert "status" not in routes[0]
    assert routes[1]["status"] == "Policy-Held" and routes[1]["local_preference"] == 200


def test_originating_ribs(runtime: Muninn) -> None:
    """Keep a prefix resolved in two RIBs even without an indirect hop block."""
    cmd = "show route extensive"
    output = (
        _capture(cmd)
        .replace("Peer AS: 65151", "Peer AS: -")
        .replace("Accepted", "Policy-Held", 1)
    )
    before, rest = output.split("Indirect next hops: 1", 1)
    origin = "10.169.14.240/32 Originating RIB: "
    output = before + origin + "inet.3\n" + origin + rest.split(origin)[1]
    route = runtime.parse(_OS, cmd, output)["inet.0"]["prefixes"]["10.220.0.0/16"][
        "routes"
    ][0]
    assert route["status"] == "Policy-Held"
    assert set(route["originating_ribs"]) == {"inet.0", "inet.3"}
    assert "indirect_next_hops" not in route


def test_repeated_destination(runtime: Muninn) -> None:
    """A second protocol can repeat the destination."""
    cmd = "show route table inet.3"
    output = (
        _capture(cmd)
        .replace("10.169.197.254/32", "10.64.4.4/32")
        .replace("LDP/9]", "Other/10]", 1)
    )
    routes = runtime.parse(_OS, cmd, output)["inet.3"]["prefixes"]["10.64.4.4/32"][
        "routes"
    ]
    assert [r["protocol"] for r in routes] == ["LDP", "Other"]


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show route table NF-TEST.inet6.0", "fe80::250:5600:b8d:fea3/128"),
        (
            "show route extensive",
            "AS path: (65151 65000) I",
        ),
        ("show route receive-protocol bgp 10.64.4.4 extensive", "Accepted"),
    ],
)
def test_bad_continuation(runtime: Muninn, command: str, marker: str) -> None:
    """An ambiguous continuation error should identify the unreadable line."""
    output = _capture(command)
    assert marker in output
    with pytest.raises(ParseError, match="bad-row"):
        runtime.parse(_OS, command, output.replace(marker, marker + "\nbad-row", 1))
