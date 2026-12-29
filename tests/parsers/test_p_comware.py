"""Comware edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    root = Path(__file__).parent / "hp_comware" / command.replace(" ", "_")
    return next(root.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "display arp",
        "display bgp peer ipv4",
        "display clock",
        "display counters inbound interface",
        "display device manuinfo",
        "display interface",
        "display interface brief",
        "display ip interface",
        "display ip routing-table",
        "display ip vpn-instance",
        "display ip vpn-instance vpnb",
        "display link-aggregation member-port",
        "display link-aggregation verbose",
        "display lldp neighbor-information list",
        "display mac-address",
        "display route-policy",
        "display vlan all",
        "display vlan brief",
    ],
)
def test_invalid_row(runtime: Muninn, command: str) -> None:
    """Report an unreadable row even after valid entries."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("comware", command, _capture(command) + "\nbad row")


def test_peer(runtime: Muninn) -> None:
    """Keep dotted AS numbers, a state reason, and omitted counters."""
    command = "display bgp peer ipv4"
    output = _capture(command).replace(
        "100        0        0    0       0 0129h15m Connect",
        "1.101      -        0    0       - never Idle (Admin)",
    )
    peer = runtime.parse("comware", command, f"[HP]\n{output}\n<HP>")["peers"][
        "2.114.82.34"
    ]
    assert peer == {
        "remote_as": "1.101",
        "messages_sent": 0,
        "out_queue": 0,
        "up_down": "never",
        "state": "Idle (Admin)",
    }


def test_route_keys(runtime: Muninn) -> None:
    """Keep parallel paths but reject an exact duplicate."""
    command = "display ip routing-table"
    output = _capture(command)
    paths = runtime.parse("comware", command, output)["entries"]["10.1.0.0/16"]["OSPF"]
    assert paths["172.16.43.6"]["Vlan-interface1601"]["cost"] == 14
    assert paths["172.16.43.82"]["GigabitEthernet0/0/45"]["cost"] == 13
    path = output.splitlines()[5]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("hp_comware", command, output + "\n" + path)


def test_arguments(runtime: Muninn) -> None:
    """Resolve an arbitrary VPN name and reject pipes and plural spellings."""
    command = "display ip vpn-instance"
    output = _capture(command + " vpnb").replace("vpnb", "red-office")
    result = runtime.parse("hpe_comware", command + " red-office", output)
    assert result["vpn_instances"]["red-office"]["index"] == 2
    for invalid in (command + " red|include", "display interfaces"):
        with pytest.raises(ParserNotFoundError):
            runtime.parse("comware", invalid, output)


def test_counters(runtime: Muninn) -> None:
    """Unsupported and overflow counters differ from zero."""
    output = _capture("display counters inbound interface")
    output = output.replace("573422", "Overflow").replace("2580", "--")
    result = runtime.parse("comware", "display counters outbound interface", output)
    assert result["interfaces"]["GigabitEthernet1/0/1"] == {
        "total_packets": "Overflow",
        "multicast_packets": 8560,
        "error_packets": 0,
    }


def test_arp_blank_age(runtime: Muninn) -> None:
    """Preserve the type and age when the neighboring column is blank."""
    command = "display arp"
    data = _capture(command).replace("16    D", "      S", 1).replace("5     D", "5")
    bindings = runtime.parse("comware", command, data)["entries"]
    static = bindings["10.20.10.1"]["001e-c1dc-fc01"]
    assert static == {"interface": "M-GigabitEthernet0/0/0", "type": "S"}
    assert bindings["10.20.1.2"]["2c23-3a40-7e18"]["aging"] == 5


@pytest.mark.parametrize(
    ("tail", "omitted"),
    [
        ("  0129h15m Idle (Admin)", "prefixes_received"),
        ("0          Idle (Admin)", "up_down"),
    ],
)
def test_blank_peer_cells(runtime: Muninn, tail: str, omitted: str) -> None:
    """Keep the state reason together when a preceding column is blank."""
    command = "display bgp peer ipv4"
    data = _capture(command).replace("0 0129h15m Connect", tail)
    peer = runtime.parse("comware", command, data)["peers"]["2.114.82.34"]
    assert omitted not in peer
    assert peer["state"] == "Idle (Admin)"


def test_counter_alignment(runtime: Muninn) -> None:
    """Keep right-aligned counters separate and join a wrapped name."""
    command = "display counters inbound interface"
    data = _capture(command).replace("2580", "    ").replace("8560           0", "8560")
    data = data.replace("GE1/0/2", "Ten-GigabitEthernet1/0/2\n       ", 1)
    ports = runtime.parse("comware", command, data)["interfaces"]
    assert ports["GigabitEthernet1/0/1"] == {
        "total_packets": 573422,
        "multicast_packets": 8560,
    }
    assert ports["Ten-GigabitEthernet1/0/2"]["error_packets"] == 30


def test_brief_columns(runtime: Muninn) -> None:
    """Read blank route and bridge fields and full or wrapped port names."""
    command = "display interface brief"
    data = _capture(command).replace("192.168.100.1", " " * 13)
    data = data.replace(
        "GE0/1                DOWN auto", "GigabitEthernet1/0/48WAIT     "
    )
    data = data.replace("GE0/2", "Ten-GigabitEthernet1/0/49\n     ")
    ports = runtime.parse("comware", command, data)["interfaces"]
    route = ports["GigabitEthernet0/0"]
    assert "primary_ip" not in route
    assert route["description"] == "The interface for connecting RouterA."
    bridge = ports["GigabitEthernet1/0/48"]
    assert "speed" not in bridge
    assert bridge["link"] == "WAIT"
    assert bridge["pvid"] == 1
    assert ports["Ten-GigabitEthernet1/0/49"]["link"] == "DOWN"


def test_interface_placeholders(runtime: Muninn) -> None:
    """Omit unavailable rates and counters even beside units and slashes."""
    command = "display interface"
    data = _capture(command).replace("40Gbps", "--Gbps").replace("0 CRC", "unknown CRC")
    port = runtime.parse("comware", command, data)["interfaces"]["Bridge-Aggregation20"]
    assert "speed" not in port and "speed_gbps" not in port
    assert "CRC" not in port["input"]["counters"]
    data = _capture(command, "005").replace("0/100/0", "N/A/100/0")
    port = runtime.parse("comware", command, data)["interfaces"]["GigabitEthernet2/0"]
    assert port["output_queues"]["Urgent"] == {"length": 100, "discards": 0}


def test_address_without_assignment(runtime: Muninn) -> None:
    """Keep the prefix when its assignment is unavailable."""
    command = "display ip interface"
    data = _capture(command).replace("Primary", "--", 1)
    port = runtime.parse("comware", command, data)["interfaces"]["LoopBack0"]
    assert port["internet_addresses"] == {"172.18.255.63/32": {}}


@pytest.mark.parametrize("separator", ["", "\n" + " " * 34])
def test_long_vpn_name(runtime: Muninn, separator: str) -> None:
    """Separate names and route distinguishers at the heading boundary."""
    command = "display ip vpn-instance"
    name = "red-office-instance-with-long-rd"
    data = _capture(command).replace("red".ljust(32), name + separator)
    instances = runtime.parse("comware", command, data)["vpn_instances"]
    assert instances[name]["rd"] == "1:1"
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("comware", command, data.replace("  black", "  garbage\n  black"))


def test_vpn_targets(runtime: Muninn) -> None:
    """Keep wrapped targets in their own instance and family."""
    command = "display ip vpn-instance vpnb"
    data = (
        _capture(command).replace("vpnb, 2", "vpnb, --").replace("       222:2\n", "")
    )
    data = data.replace("222:2 111:1", "222:2\n       111:1")
    data += "\n" + _capture(command).replace("vpnb", "red")
    instances = runtime.parse("comware", command, data)["vpn_instances"]
    assert "index" not in instances["vpnb"]
    assert instances["vpnb"]["address_families"]["IPv4"] == {
        "import_vpn_targets": ["222:2", "111:1"]
    }
    assert instances["red"]["address_families"]["IPv4"]["export_vpn_targets"] == [
        "222:2"
    ]


def test_lacp_blank_columns(runtime: Muninn) -> None:
    """Preserve member indexes when the priority or flags are absent."""
    command = "display link-aggregation verbose"
    data = _capture(command).replace("0x8000, 7848-5933-6485", "--")
    data = data.replace("32768    1", "         1", 1).replace("{ACDEF}", "")
    data = data.replace("Management VLANs: None", "Management VLANs: --")
    data = data.replace("XGE1/0/0/2", "Ten-GigabitEthernet1/0/0/2\n  ")
    agg = runtime.parse("comware", command, data)["interfaces"]["Bridge-Aggregation10"]
    assert "system_id" not in agg and "management_vlans" not in agg
    assert agg["local"]["Ten-GigabitEthernet1/0/0/2"]["index"] == 6
    name = "Ten-GigabitEthernet1/0/0/1"
    assert agg["local"][name] == {
        "status": "S",
        "index": 1,
        "oper_key": 1,
        "annotation": "R",
    }
    assert agg["remote"][name]["system_id"] == "aaaa-bbbb-8be8"


def test_lldp_names(runtime: Muninn) -> None:
    """Separate port IDs from system names in both column orders."""
    command = "display lldp neighbor-information list"
    data = (
        _capture(command)
        .replace("SW-TEST-001", " " * 11)
        .replace("SW-TEST-002", "SW TEST 002")
    )
    neighbors = runtime.parse("comware", command, data)["neighbors"]
    first = neighbors["Ten-GigabitEthernet1/0/1"]["bcea-fa00-0001"]
    assert "system_name" not in first["Ten-GigabitEthernet1/0/30"]
    second = neighbors["Ten-GigabitEthernet1/0/17"]["5c8a-3800-0002"]
    assert second["Ten-GigabitEthernet1/0/29"]["system_name"] == "SW TEST 002"
    data = _capture(command, "002").replace("SWITCH01", "", 1)
    data = data.replace("Ten-GigabitEthernet2/0/47", "Port 1".ljust(25))
    neighbors = runtime.parse("comware", command, data)["neighbors"]
    first = neighbors["Ten-GigabitEthernet1/0/0/1"]["bcea-fa00-0033"]
    assert "system_name" not in first["Ten-GigabitEthernet1/0/47"]
    second = neighbors["Ten-GigabitEthernet1/0/0/2"]["bcea-fa00-0033"]
    assert second["Port 1"]["system_name"] == "SWITCH01"


def test_mac_blank_columns(runtime: Muninn) -> None:
    """Keep the aging status independent of the port index."""
    command = "display mac-address"
    data = (
        _capture(command)
        .replace("AGING\n", "\n", 1)
        .replace("GigabitEthernet1/0/20", " " * 21)
    )
    vlans = runtime.parse("comware", command, data)["vlans"]
    assert vlans["1"]["0000-1111-2222"] == {
        "state": "Learned",
        "port_index": "Bridge-Aggregation1",
    }
    assert vlans["10"]["fedc-ba09-8765"] == {
        "state": "Learned",
        "aging_time_seconds": "NOAGED",
    }


def test_missing_membership(runtime: Muninn) -> None:
    """Distinguish unavailable membership from an explicitly empty list."""
    command = "display vlan all"
    data = _capture(command).replace("None", "--", 1)
    vlans = runtime.parse("comware", command, data)["vlans"]
    assert "tagged_ports" not in vlans["1"]
    assert vlans["100"]["untagged_ports"] == []
    command = "display interface"
    data = _capture(command).replace("None", "--")
    ports = runtime.parse("comware", command, data)["interfaces"]
    assert "tagged_vlans" not in ports["Ten-GigabitEthernet1/0/1"]


def test_counter_garbage(runtime: Muninn) -> None:
    """Reject a malformed counter row even when it starts like a legend."""
    command = "display counters inbound interface"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("comware", command, _capture(command) + "\nOverflow: bad row")


def test_incomplete_route(runtime: Muninn) -> None:
    """A missing column must never turn a prefix into the previous route's protocol."""
    command = "display ip routing-table"
    data = _capture(command)
    with pytest.raises(ParseError, match="10.1.0.0/16"):
        runtime.parse(
            "comware", command, data.replace("OSPF   10   14", "       10   14")
        )
    result = runtime.parse(
        "comware", command, data.replace("OSPF   10   14", "OSPF        14")
    )
    route = result["entries"]["10.1.0.0/16"]["OSPF"]["172.16.43.6"]
    assert route["Vlan-interface1601"] == {"cost": 14}


def test_vpn_without_timestamp(runtime: Muninn) -> None:
    """Preserve the RD without a creation timestamp."""
    command = "display ip vpn-instance"
    data = _capture(command).replace("2017/05/18 05:48:17", "--")
    assert runtime.parse("comware", command, data)["vpn_instances"]["red"] == {
        "rd": "1:1"
    }
