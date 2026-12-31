"""FastIron edge cases based on Brocade and Ruckus CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    root = Path(__file__).parent / "ruckus_fastiron" / command.replace(" ", "_")
    return next(root.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show arp",
        "show interfaces",
        "show interfaces brief",
        "show lag brief",
        "show lldp neighbors",
        "show lldp neighbors detail",
        "show mac-address",
        "show media validation",
        "show metro",
        "show monitor",
        "show span",
        "show topo",
        "show trunk",
        "show version",
        "show vlan",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Report unreadable data after valid rows."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("fastiron", command, _capture(command) + "\nbad row")


def test_arp_observations(runtime: Muninn) -> None:
    """Keep repeated bindings, reject duplicate rows, and retain word ages."""
    command = "show arp"
    output = _capture(command, "003").replace("0    lg7", "never    lg7", 1)
    entries = runtime.parse("brocade_fastiron", command, output)["routing_instances"][
        "default"
    ]
    assert entries["10.101.1.27"][0]["age"] == "never"
    assert [entry["number"] for entry in entries["10.221.1.208"]] == [161, 162]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("fastiron", command, output + "\n" + output.splitlines()[3])


def test_interface_brief_states(runtime: Muninn) -> None:
    """Keep an unfamiliar link state and reject a port listed twice."""
    command = "show interfaces brief"
    output = _capture(command, "002")
    row = next(line for line in output.splitlines() if line.startswith("1/1/2 "))
    errored = row.replace(row.split()[1].ljust(7), "ERR-DIS", 1)
    entries = runtime.parse("fastiron", command, output.replace(row, errored))
    assert entries["interfaces"]["1/1/2"]["link"] == "ERR-DIS"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("fastiron", command, output + "\n" + row)


@pytest.mark.parametrize(
    ("command", "word"),
    [("show media validation", "Yes"), ("show trunk", "Yes"), ("show lag brief", "Y")],
)
def test_binary_fields(runtime: Muninn, command: str, word: str) -> None:
    """Reject invalid flag values instead of returning false."""
    with pytest.raises(ParseError, match="Maybe"):
        runtime.parse("fastiron", command, _capture(command).replace(word, "Maybe", 1))


def test_short_interface(runtime: Muninn) -> None:
    """A short interface record can report fewer attributes and an unfamiliar state."""
    command = "show interfaces"
    output = _capture(command).splitlines()[0].replace("is up", "is suspended", 1)
    entry = runtime.parse("fastiron", command, output)["interfaces"]["1"]
    assert entry == {"status": "suspended", "line_protocol": "up"}


def test_mac_placeholder(runtime: Muninn) -> None:
    """Keep a word age without mistaking a missing port for its name."""
    command = "show mac-address"
    output = _capture(command).replace("2/1        0", "--     never", 1)
    entry = runtime.parse("fastiron", command, output)["vlans"]["1000"]
    assert entry["6cae.8b2d.c979"] == {"age": "never"}


def test_trunk_columns(runtime: Muninn) -> None:
    """A missing column cannot shift the status to a different port."""
    command = "show trunk"
    output = _capture(command, "002").replace("ready   ready", "ready")
    with pytest.raises(ParseError, match="LACP_Status"):
        runtime.parse("fastiron", command, output)


def test_terminal_boundaries(runtime: Muninn) -> None:
    """Only strip a matching command echo and the final prompt."""
    command = "show monitor"
    output = _capture(command)
    terminal = f"ICX# {command}\n{output}\nICX#".replace("\n", "\r\n")
    assert runtime.parse("fastiron", command, terminal) == runtime.parse(
        "fastiron", command, output
    )
    with pytest.raises(ParseError, match="ICX#"):
        runtime.parse("fastiron", command, output + "\nICX#\nbad row")


@pytest.mark.parametrize(
    ("command", "case", "old", "new", "path"),
    [
        ("arp", "001", "ARPA   Vlan10", "ARPA", "entries 10.51.250.70 interface"),
        ("arp", "002", "Dynamic  0", "Dynamic   ", "entries 10.103.3.1 age"),
        ("arp", "002", "Total ARP Entries : 3", "", "total_arp_entries"),
        (
            "interfaces brief",
            "001",
            "Forward",
            "       ",
            "interfaces 1 state",
        ),
        (
            "interfaces",
            "001",
            "36132912",
            "--",
            "interfaces 1 input_rate bits_per_second",
        ),
        (
            "interfaces",
            "001",
            "8 input errors",
            "- input errors",
            "interfaces 1 counters input_errors",
        ),
        ("interfaces", "001", "10240 bytes", "N/A bytes", "interfaces 1 ip_mtu_bytes"),
        (
            "interfaces",
            "003",
            "11119857",
            "        ",
            "interfaces 2/3/3 uc_egress_queues 9 queued_packets",
        ),
        (
            "interfaces",
            "003",
            "Total drop                             0",
            "Total drop  -",
            "interfaces 2/3/3 oversubscribed_ingress_drops total_drop",
        ),
        ("lag brief", "001", "e 1/1/24", "", "lags 1G-Lag port_list"),
        ("lag brief", "001", "2/3/1    e", "         e", "lags 10G-Lag2 primary"),
        (
            "lldp neighbors",
            "001",
            "B,R",
            "   ",
            "neighbors Gi1/3 core-sw01 Gi0/3 capabilities",
        ),
        (
            "lldp neighbors",
            "001",
            "120",
            "--",
            "neighbors Gi1/3 core-sw01 Gi0/3 hold_time",
        ),
        ("lldp neighbors", "001", "Total entries displayed: 1", "", "total_entries"),
        (
            "lldp neighbors detail",
            "001",
            "101 seconds",
            "-- seconds",
            "neighbors 1 0024.38a5.5f31 ttl_seconds",
        ),
        (
            "lldp neighbors detail",
            "001",
            "120 seconds",
            "-- seconds",
            "neighbors 1 0024.38a5.5f31 time_to_live_seconds",
        ),
        (
            "lldp neighbors detail",
            "001",
            "ifIndex: 66",
            "ifIndex: -",
            "neighbors 1 0024.38a5.5f31 aggregated_port_ifindex",
        ),
        (
            "mac-address",
            "001",
            "0      1000",
            "       1000",
            "vlans 1000 6cae.8b2d.c979 age",
        ),
        ("media validation", "001", "No  ", "    ", "ports 1/2/1 supported"),
        ("media validation", "001", "CISCO-OEM", "         ", "ports 1/2/1 vendor"),
        ("media validation", "001", "10GE SR 300m (SFP+)", "", "ports 1/2/1 type"),
        ("metro", "001", "primary", "       ", "rings 10 interfaces 1/1/24 role"),
        ("metro", "001", "regular", "", "rings 10 interfaces 1/1/24 interface_type"),
        ("metro", "001", "master     10", "           10", "rings 10 role"),
        ("metro", "001", "10901939", "        ", "rings 10 rhps_sent"),
        ("monitor", "001", "  18", "", "monitored_ports 10 input_mirrored_by"),
        ("span", "001", "8000001bed6b2941", "", "vlans 1 ports 2 designated_bridge"),
        ("span", "001", "1760890", "       ", "vlans 1 last_change_seconds"),
        (
            "topo",
            "001",
            "master-vlan 10",
            "master-vlan --",
            "topology_groups 10 master_vlan",
        ),
        (
            "trunk",
            "001",
            "Forward    ",
            "",
            "operational_trunks 129 ports 1/3/1 port_state",
        ),
        (
            "trunk",
            "002",
            "ready   ready",
            "        ready",
            "operational_trunks 5 ports 5 lacp_status",
        ),
        ("version", "001", "512 MB", "-- MB", "dram_mb"),
        ("version", "001", "dbvIHGMoFHK", "-", "units 1 slots 1 license_id"),
        ("version", "001", "rev 01", "rev -", "units 1 slots 1 p_engines 0 revision"),
        ("version", "001", "role = active", "role = unknown", "bootup_role"),
        ("vlan", "001", "1024", "--", "maximum_port_vlan_entries"),
    ],
)
def test_unreported_field(
    runtime: Muninn, command: str, case: str, old: str, new: str, path: str
) -> None:
    """A blank cell or placeholder must leave every other value in place."""
    command = "show " + command
    raw = _capture(command, case)
    expected = runtime.parse("fastiron", command, raw)
    *parents, key = path.split()
    entry = expected
    for parent in parents:
        entry = entry[parent]
    del entry[key]
    assert runtime.parse("fastiron", command, raw.replace(old, new, 1)) == expected


def test_wrapped_names(runtime: Muninn) -> None:
    """Keep full-width and wrapped identifiers with their own data."""
    command = "show lldp neighbors"
    name = "core-switch-rack1234"
    for suffix in ("", "-stack\n" + " " * 20):
        raw = _capture(command).replace("core-sw01           ", name + suffix)
        ports = runtime.parse("fastiron", command, raw)["neighbors"]["Gi1/3"]
        assert ports[(name + suffix).strip()]["Gi0/3"]["hold_time"] == 120
    command = "show lag brief"
    raw = _capture(command).replace("10G-Lag2      ", name + "\n" + " " * 14)
    assert runtime.parse("fastiron", command, raw)["lags"][name]["primary"] == "2/3/1"


@pytest.mark.parametrize(
    ("case", "old", "new", "trunk", "port"),
    [
        ("001", "none     enable", "New Port enable", "129", "1/3/1"),
        ("002", "none    none", "New Portnone", "5", "5"),
    ],
)
def test_trunk_names(
    runtime: Muninn, case: str, old: str, new: str, trunk: str, port: str
) -> None:
    """Read names with spaces in either table orientation."""
    command = "show trunk"
    raw = _capture(command, case).replace(old, new, 1)
    ports = runtime.parse("fastiron", command, raw)["configured_trunks"][trunk]["ports"]
    assert ports[port]["port_name"] == "New Port"


def test_topology_range(runtime: Muninn) -> None:
    """Reject chained ranges instead of silently skipping the second 'to'."""
    command = "show topo"
    raw = _capture(command).replace("151 to 152", "151 to 152 to 153")
    with pytest.raises(ParseError, match="152 to 153"):
        runtime.parse("fastiron", command, raw)


@pytest.mark.parametrize(
    ("command", "start", "end", "path"),
    [
        ("lag brief", "LACP Short", "LAG           Type", "lacp_short_timeout"),
        ("metro", "Ring interfaces", "RHPs sent", "rings 10 interfaces"),
        ("metro", "RHPs sent", "Metro Ring 171", "rings 10 rhps_sent"),
        ("span", "Port STP Parameters", "Spanning-tree is not", "vlans 1 ports"),
        (
            "topo",
            "Per vlan free ports",
            "Topology Group 13",
            "topology_groups 10 free_ports",
        ),
        ("version", "UNIT 1: SL 1:", "800 MHz ARM", "units 1 slots"),
    ],
)
def test_absent_block(
    runtime: Muninn, command: str, start: str, end: str, path: str
) -> None:
    """Omit absent optional blocks without consuming the next section."""
    command = "show " + command
    raw = _capture(command)
    raw = raw[: raw.index(start)] + raw[raw.index(end) :]
    result = runtime.parse("fastiron", command, raw)
    *parents, key = path.split()
    for parent in parents:
        result = result[parent]
    assert key not in result


def test_lldp_blank_capability(runtime: Muninn) -> None:
    """Do not mistake part of a remote port ID for a capability."""
    command = "show lldp neighbors"
    raw = _capture(command).replace("B,R", "   ").replace("Gi0/3", "Port 3")
    ports = runtime.parse("fastiron", command, raw)["neighbors"]["Gi1/3"]["core-sw01"]
    assert ports == {"Port 3": {"hold_time": 120}}
    raw = _capture(command).replace("core-sw01", "core sw01").replace("B,R", "   ")
    ports = runtime.parse("fastiron", command, raw)["neighbors"]["Gi1/3"]["core sw01"]
    assert ports == {"Gi0/3": {"hold_time": 120}}
