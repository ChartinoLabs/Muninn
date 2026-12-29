"""FortiOS parser checks using variations on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "fortinet_fortios"


def _capture(command: str) -> str:
    fixture = next((_FIXTURES / command.replace(" ", "_")).glob("001_*/input.txt"))
    return fixture.read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("get system arp", "192.168.1.110"),
        ("get system interface", "name: lan1"),
        ("get system ha status", "rx-bytes/packets"),
        ("get router info bgp summary", "10.205.35.95"),
        ("get router info routing-table all", "[10/0] via"),
        ("execute dhcp lease-list", "10.0.0.4"),
        ("execute dhcp lease-list", "Guest_Wifi"),
        ("fnsysctl ifconfig", "TX packets:"),
        ("execute log display", "2: date="),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, marker: str) -> None:
    """Report unreadable data in the middle of a table."""
    rows = _capture(command).splitlines()
    rows[next(i for i, row in enumerate(rows) if marker in row)] = "unreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("fortigate", command, "\n".join(rows))


def test_idle_neighbor(runtime: Muninn) -> None:
    """An idle neighbor can lack capabilities and address families."""
    command = "get router info bgp neighbors"
    header = _capture(command).split("BGP state =")[0]
    output = header.replace("65400", "1.101") + "BGP state = Idle\nFGT # "
    peer = runtime.parse("fortios", command, output)["vrfs"]["0"]["10.105.1.254"]
    assert peer["state"] == "Idle"
    assert peer["remote_as"] == "1.101"
    assert "up_for" not in peer and "address_families" not in peer


def test_repeated_interface(runtime: Muninn) -> None:
    """Repeated identifiers cannot overwrite an earlier entry."""
    command = "get system interface"
    output = _capture(command).replace("name: lan2 ", "name: lan1 ")
    with pytest.raises(ParseError, match="lan1"):
        runtime.parse("fortinet", command, output)


@pytest.mark.parametrize("value", ["Maybe", "yes"])
def test_invalid_boolean(runtime: Muninn, value: str) -> None:
    """The architecture flag accepts only yes or no."""
    command = "get system status"
    output = _capture(command).replace("x86-64: Yes", f"x86-64: {value}")
    with pytest.raises(ParseError, match=value):
        runtime.parse("fortios", command, output)


@pytest.mark.parametrize(
    ("command", "other"),
    [
        ("get hardware nic lan", "get hardware nic wan1"),
        (
            "diagnose lldprx port neighbor details lan1",
            "diagnose lldprx port neighbor details vlan.100",
        ),
        ("execute ping", "execute ping 8.8.8.8"),
        ("execute traceroute", "execute traceroute 8.8.8.8"),
    ],
)
def test_arguments(runtime: Muninn, command: str, other: str) -> None:
    """A matching command argument does not supply unprinted output fields."""
    output = _capture(command)
    assert runtime.parse("fortios", other, output) == runtime.parse(
        "fortios", command, output
    )


@pytest.mark.parametrize(
    "command",
    sorted(
        p.name.replace("_", " ")
        for p in _FIXTURES.iterdir()
        if p.is_dir() and any(p.glob("001_*/input.txt"))
    ),
)
def test_terminal_lines(runtime: Muninn, command: str) -> None:
    """An echo and a trailing VDOM prompt leave the result unchanged."""
    output = _capture(command)
    terminal = f"FGT (root) # {command}\n{output}\nFGT (root) # ".replace("\n", "\r\n")
    assert runtime.parse("fortios", command, terminal) == runtime.parse(
        "fortios", command, output
    )


def test_process_columns(runtime: Muninn) -> None:
    """A wrapped process name and absent measurements preserve column positions."""
    cmd = "diagnose sys top"
    output = (
        _capture(cmd).replace("0U,", "-U,").replace("newcli", "long-process-name\n    ")
    )
    output = (
        output.replace("0.1     0.5", "-     0.5")
        .replace("0.1     0.4", "        0.4")
        .replace("0.0     1.8", "0.0")
    )
    data = runtime.parse("fortios", cmd, output)
    assert "user" not in data
    procs = data["processes"]
    assert procs["29806"] == {
        "name": "long-process-name",
        "state": "R",
        "memory_percent": 0.5,
    }
    assert procs["29800"]["memory_percent"] == 0.4
    assert "memory_percent" not in procs["199"]


def test_full_lease_columns(runtime: Muninn) -> None:
    """An overflowing IP and a full-width hostname leave VCI intact."""
    cmd = "execute dhcp lease-list"
    output = (
        _capture(cmd)
        .replace("10.0.0.4      ", "192.168.101.120 ")
        .replace("MyOtherPhone    ", "MyOtherPhone1234")
    )
    lease = runtime.parse("fortios", cmd, output)["interfaces"]["Staff_Wifi"][
        "192.168.101.120"
    ]
    assert lease["hostname"] == "MyOtherPhone1234" and lease["vci"] == "MSFT 5.0"


def test_lease_heading(runtime: Muninn) -> None:
    """Identify the broken column header after a valid table."""
    cmd = "execute dhcp lease-list"
    output = _capture(cmd).replace("Guest_Wifi\nIP ", "Guest_Wifi\nbroken ")
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("fortios", cmd, output)
    with pytest.raises(ParseError, match="oops"):
        runtime.parse(
            "fortios", cmd, _capture(cmd).replace("       Joes", " oops  Joes")
        )


def test_interface_labels(runtime: Muninn) -> None:
    """Keep wrapped settings after a blank value and reject unknown labels."""
    cmd = "get system interface"
    output = _capture(cmd).replace(
        "lan1   status: up    type: physical", "lan1\n   status:     type: physical"
    )
    output = output.replace("\nname:", "\n  name:")
    assert runtime.parse("fortios", cmd, output)["interfaces"]["lan1"] == {
        "type": "physical"
    }
    with pytest.raises(ParseError, match="bogus"):
        runtime.parse(
            "fortios", cmd, output.replace("drop-fragment: disable", "bogus:")
        )


def test_blank_arp_columns(runtime: Muninn) -> None:
    """Keep the MAC or age when its neighbor column is blank."""
    cmd = "get system arp"
    output = (
        _capture(cmd)
        .replace("0          b0", "           b0")
        .replace("3c:9b:d6:66:52:ab", " " * 17)
    )
    entries = runtime.parse("fortios", cmd, output)["interfaces"]["lan"]
    assert entries["192.168.1.4"] == {"hardware_address": "b0:a8:6e:01:61:81"}
    assert entries["192.168.1.110"] == {"age_minutes": 0}
    with pytest.raises(ParseError, match="192.168.1.111"):
        runtime.parse("fortios", cmd, output.replace("d2 lan", "d2 -"))


def test_bgp_columns(runtime: Muninn) -> None:
    """Missing counters and blank columns cannot shift session state."""
    cmd = "get router info bgp summary"
    output = (
        _capture(cmd)
        .replace("0 BGP community entries", "")
        .replace("version is 13", "version is -")
    )
    output = (
        output.replace("43173", " " * 5)
        .replace(" Active", "")
        .replace("10.205.35.95   ", "10.205.35.95\n   ")
    )
    data = runtime.parse("fortios", cmd, output)
    assert "table_version" not in data and "community_entries" not in data
    peer = data["neighbors"]["10.204.35.84"]
    assert "messages_received" not in peer and "state" not in peer
    assert peer["messages_sent"] == 43182 and peer["up_down"] == "09w3d01h"
    assert data["neighbors"]["10.205.35.95"]["prefixes_received"] == 1
    with pytest.raises(ParseError, match="neighbors 4"):
        runtime.parse(
            "fortios",
            cmd,
            output.split("10.204.35.84")[0] + "Total number of neighbors 4",
        )


def test_route_tables(runtime: Muninn) -> None:
    """Repeated legends and wrapped routes stay with the correct VRF."""
    cmd = "get router info routing-table all"
    first = _capture(cmd)
    second = first.replace("VRF=0", "VRF=1").replace("[110/10]", "\n    [110/N/A]")
    tables = runtime.parse("fortios", cmd, first + "\n" + second)["vrfs"]
    assert tables["0"]["0.0.0.0/0"]["O*E2"][0]["metric"] == 10
    assert "metric" not in tables["1"]["0.0.0.0/0"]["O*E2"][0]


def test_ha_placeholders(runtime: Muninn) -> None:
    """Missing report age, speed and counters leave other fields intact."""
    cmd = "get system ha status"
    output = (
        _capture(cmd)
        .replace("updated 3", "updated -")
        .replace("sessions=783", "sessions=--")
    )
    output = output.replace("1000auto, up", "N/A, probing").replace("161193511", "N/A")
    data = runtime.parse("fortios", cmd, output)
    serial = "FG200Dxxxxxxxxxx"
    usage = data["system_usage"][serial][0]
    assert "sessions" not in usage and "updated_seconds_ago" not in usage
    port = data["hbdev"][serial][0]["interfaces"]["port16"]
    assert "speed" not in port and "rx_packets" not in port
    assert port["status"] == "probing" and port["rx_dropped"] == 0


def test_link_values(runtime: Muninn) -> None:
    """Keep word-valued link settings and omit unreported addresses."""
    cmd = "get hardware nic lan"
    output = (
        _capture(cmd)
        .replace("12:34:56:78:90:ab", "N/A", 1)
        .replace("1000", "auto")
        .replace("duplex_setting  :1", "duplex_setting  :half")
    )
    data = runtime.parse("fortios", cmd, output)
    assert "current_hwaddr" not in data
    assert (
        data["link"]["speed_setting"] == "auto"
        and data["link"]["duplex_setting"] == "half"
    )
    cmd = "get system interface physical"
    output = _capture(cmd).replace("speed: n/a", "speed: auto", 1)
    assert (
        runtime.parse("fortios", cmd, output)["groups"]["onboard"]["dmz1"]["speed_mbps"]
        == "auto"
    )


def test_ping_ttl(runtime: Muninn) -> None:
    """Placeholders leave neighboring numeric fields intact."""
    cmd = "execute ping"
    reply = runtime.parse("fortios", cmd, _capture(cmd).replace("ttl=110", "ttl=-"))[
        "replies"
    ]["0"]
    assert "ttl" not in reply and reply["time_ms"] == 25.9


def test_ifconfig_mtu(runtime: Muninn) -> None:
    """Read a wrapped interface and placeholder MTU."""
    cmd = "fnsysctl ifconfig"
    output = (
        _capture(cmd)
        .replace("nturbo_rx       Link", "long-interface\n       Link")
        .replace("MTU:1500", "MTU:-")
    )
    port = runtime.parse("fortios", cmd, output)["interfaces"]["long-interface"]
    assert "mtu" not in port and port["metric"] == 1


def test_ospf_counts(runtime: Muninn) -> None:
    """Do not split within a slash-delimited placeholder."""
    cmd = "get router info ospf status"
    output = _capture(cmd).replace("9(11)", "-(11)").replace("0/5", "N/A/5")
    process = runtime.parse("fortios", cmd, output)["vrfs"]["default"]["0"]
    assert "incoming_dd_neighbors" not in process and process["outgoing_dd_limit"] == 5
    area = process["areas"]["0.0.0.0"]
    assert "interfaces" not in area and area["interfaces_parenthesized"] == 11


def test_vm_resources(runtime: Muninn) -> None:
    """A missing CPU limit leaves the CPU count intact."""
    cmd = "get system status"
    output = (
        (_FIXTURES / "get_system_status/003_evaluation/input.txt")
        .read_text()
        .replace("CPU/1", "CPU/-")
    )
    vm = runtime.parse("fortios", cmd, output)["vm_resources"]
    assert "allowed_cpus" not in vm and vm["cpus"] == 1
