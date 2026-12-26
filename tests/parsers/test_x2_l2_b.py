"""Exercise IOS-XE switching and clock variants with edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "case",
    [
        "show_mrp_ring_4/001_open",
        "show_mrp_ring_20_statistics_all/001_beacons",
        "show_network-clocks_synchronization_t0_detail/001_external",
        "show_network-clocks_synchronization_interface_TwentyFiveGigE0_0_18/001_timers",
        "show_rep_topology_segment_11/001_bridges",
        "show_port-security_interface_Gi1_0_1_address_vlan/001_default",
        "show_prp_channel_detail/001_members",
        "show_spanning-tree_mst_interface_TenGigabitEthernet1_1_2/001_backup",
        "show_spanning-tree_vlan_200_inconsistentports/002_group",
        "show_vlan_remote-span/001_vlans",
        "show_vlan_virtual-port/001_slots",
        "show_vlan_private-vlan_type/001_types",
        "show_vlans_dot1q_2_second-dot1q_3/001_stacked",
        "show_vrrp_vpn_1/001_primary",
    ],
)
def test_unreadable_row(case: str) -> None:
    """An unexpected row must survive in the error even after valid data."""
    directory = Path(__file__).parent / "iosxe" / case.split("/")[0]
    override = directory / "command.txt"
    command = (
        override.read_text().strip()
        if override.exists()
        else directory.name.replace("_", " ")
    )
    with pytest.raises(ParseError, match="broken row"):
        Muninn.parse("iosxe", command, _capture(case) + "\nbroken row")


def test_partial_group() -> None:
    """A down group can end before the timer lines."""
    output = _capture("show_vrrp_vpn_1/001_primary").split("advertisement-timer")[0]
    output = output.replace("primary", "down").replace("115", "N/A")
    result = Muninn.parse("iosxe", "show vrrp vpn 1", output)
    group = result["vpns"]["1"]["GigabitEthernet2/3.101"]["1"]
    assert group["vrrp_state"] == "down"
    assert "priority" not in group and "advertisement_timer" not in group


def test_duplicate_port() -> None:
    """Aliases for the same member cannot overwrite one another."""
    output = _capture("show_prp_channel_detail/001_members")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse(
            "iosxe",
            "show prp channel detail",
            output.replace("Gi1/2", "GigabitEthernet1/1"),
        )


def test_inner_vlans() -> None:
    """Keep statistics for distinct inner tags under the same outer VLAN."""
    output = _capture("show_vlans_dot1q_2_second-dot1q_3/001_stacked")
    command = "show vlans dot1q 2 second-dot1q 3"
    result = Muninn.parse(
        "iosxe", command, output + "\n" + output.replace("2/3", "2/4")
    )
    assert set(result["vlans"]["2"]["inner_vlans"]) == {"3", "4"}
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, output + "\n" + output)


def test_dot1q_interface_argument() -> None:
    """Use the port in the statistics header and exclude piped commands."""
    output = _capture("show_vlans_dot1q_50_GigabitEthernet3_0_0/001_drops")
    command = "show vlans dot1q 50 Gi3/0/0"
    result = Muninn.parse("iosxe", command, output)
    assert "GigabitEthernet3/0/0" in result["vlans"]["50"]["interfaces"]
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command + "|count", output)

    for unsupported in (
        "show vlans dot1q 50",
        "show vlans dot1q 50 gigabitethernet3/0/0 Gi3/0/0",
    ):
        with pytest.raises(ParserNotFoundError):
            Muninn.parse("iosxe", unsupported, output)


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_inconsistentports_system_compatibility(os: str) -> None:
    """System-wide output can include unrelated lines and repeat a port."""
    output = _capture("show_spanning-tree_vlan_200_inconsistentports/002_group")
    output = output.replace("in vlan 200", "in the system")
    row = output.splitlines()[2]
    command = "show spanning-tree inconsistentports"
    expected = Muninn.parse(os, command, output)
    assert Muninn.parse(os, command, output + "\nextra line\n" + row) == expected


@pytest.mark.parametrize("gap", ["", "\n" + " " * 52])
def test_wrapped_inconsistent_port(gap: str) -> None:
    """A long port can wrap before the reason and the count may be unset."""
    output = _capture("show_spanning-tree_vlan_200_inconsistentports/002_group")
    name = "HundredGigabitEthernet1/0/7.123"
    output = output.replace("TenGigabitEthernet0/0/19".ljust(31), name + gap)
    output = output.replace("200 : 1", "200 : --")
    result = Muninn.parse(
        "iosxe", "show spanning-tree vlan 200 inconsistentports", output
    )
    assert result["groups"]["G0"]["200"][name] == "Root Inconsistent"
    assert result["vlan_id"] == "200" and "inconsistent_count" not in result


def test_sparse_ring_ports() -> None:
    """Keep a single port's value in the correct half of the display."""
    output = _capture("show_mrp_ring_4/001_open")
    output = output.replace("Gi1/0/7", " " * 7)
    output = output.replace(
        "Forwarding                 Status         :Forwarding", "Down"
    )
    ports = Muninn.parse("iosxe", "show mrp ring 4", output)["rings"]["4"]["ports"]
    assert ports["1"]["status"] == "Down" and "interface" not in ports["1"]
    assert (
        ports["2"]["interface"] == "GigabitEthernet1/0/8" and "status" not in ports["2"]
    )
    with pytest.raises(ParseError, match="invalid port"):
        Muninn.parse(
            "iosxe", "show mrp ring 4", output.replace("Gi1/0/8", "invalid port")
        )


@pytest.mark.parametrize("gap", ["", "\n" + " " * 44])
def test_long_ring_interface(gap: str) -> None:
    """A full first column can touch the second label or push it to a new line."""
    output = _capture("show_mrp_ring_4/001_open")
    name = "HundredGigabitEthernet1/0/7"
    output = output.replace("Gi1/0/7".ljust(27), name + gap)
    ports = Muninn.parse("iosxe", "show mrp ring 4", output)["rings"]["4"]["ports"]
    assert ports["1"]["interface"] == name
    assert ports["2"]["interface"] == "GigabitEthernet1/0/8"


def test_sparse_address_counts() -> None:
    """A blank maximum must leave the current count in the last column."""
    output = _capture("show_port-security_interface_Gi1_0_1_address_vlan/001_default")
    output = output.replace("4096", "--").replace("default", " " * 7)
    output += "\n3     default"
    result = Muninn.parse(
        "iosxe", "show port-security interface Gi1/0/1 address vlan", output
    )
    assert result == {"vlans": {"2": {"current": 3}, "3": {"maximum": "default"}}}


def test_missing_member_state() -> None:
    """A member with a blank state keeps its logical slot and protocol."""
    output = _capture("show_prp_channel_detail/001_members")
    output = output.replace("Port state = Inuse", "Port state =", 1)
    channel = Muninn.parse("iosxe", "show prp channel detail", output)["channels"][
        "PR1"
    ]
    member = channel["interfaces"]["GigabitEthernet1/1"]
    assert member["logical_slot_port"] == "1/1" and "port_state" not in member
    assert member["protocol"] == "Enabled"


def test_sparse_mst() -> None:
    """Missing status, BPDU counters and VLANs leave the other fields intact."""
    output = _capture(
        "show_spanning-tree_mst_interface_TenGigabitEthernet1_1_2/001_backup"
    )
    output = (
        output.replace("LRN", "   ").replace("30-40", "").replace("10,", "not set,")
    )
    output = output.replace("no             (default)", "")
    ports = Muninn.parse("iosxe", "show spanning-tree mst interface Te1/1/2", output)
    instances = ports["interfaces"]["TenGigabitEthernet1/1/2"]
    assert (
        "edge_port" not in instances["0"]
        and instances["0"]["port_guard"] == "none (default)"
    )
    assert instances["0"]["bpdu"] == {"received": 9}
    assert instances["4"] == {
        "role": "Desg",
        "cost": 2000,
        "priority": 128,
        "port_number": 54,
    }


def test_slot_placeholders() -> None:
    """Unavailable totals are omitted without recomputing them."""
    output = _capture("show_vlan_virtual-port/001_slots")
    output = output.replace("2800", "--").replace("16601", "N/A")
    assert Muninn.parse("iosxe", "show vlan virtual-port", output) == {
        "slots": {"4": 1, "5": 13800}
    }


def test_wrapped_remote_span() -> None:
    """Keep the order when a list wraps at a comma."""
    output = _capture("show_vlan_remote-span/001_vlans").replace("100,", "100,\r\n")
    assert Muninn.parse("iosxe", "show vlan remote-span", output)[
        "remote_span_vlans"
    ] == ["100", "400", "500"]


def test_blank_private_vlan_type() -> None:
    """The VLAN ID remains present even with an empty type column."""
    output = _capture("show_vlan_private-vlan_type/001_types").replace("community", "")
    vlans = Muninn.parse("iosxe", "show vlan private-vlan type", output)["vlans"]
    assert vlans["501"] == {} and vlans["502"]["type"] == "isolated"
