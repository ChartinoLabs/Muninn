"""Check ACI switch headers and inactive features at the runtime boundary."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


@pytest.mark.parametrize(
    ("command", "text"),
    [
        ("show vpc", "Not active"),
        ("show lldp neighbors", "% LLDP is not running"),
        ("show interface", "Not running"),
        ("show version", "Software\nHardware"),
        ("show inventory", 'NAME: "Chassis",  DESCR: "Nexus"'),
        ("show vpc", "vPC status\nid Port Status Consistency Reason Active vlans"),
        ("show interface switchport", "Name: Ethernet1/1"),
        ("show interface status", "----\nPort Name Status Vlan Duplex Speed Type\n---"),
        (
            "show interface brief",
            "Ethernet VLAN Type Mode Status Reason Speed Port\nInterface Ch #",
        ),
        (
            "show ip interface brief",
            'IP Interface Status for VRF "red"(4)\nInterface Address Interface Status',
        ),
        ("show ip interface mgmt0", 'IP Interface Status for VRF "management"(2)'),
        ("show module", "Mod  Ports  Module-Type   Model  Status\n---  -----  ---"),
        ("show environment", "Fan:\n----\nFan Model Hw Status\n----"),
        ("show vrf all detail", "VRF-Name VRF-ID State Reason"),
        ("show vrf detail", "VRF-Name VRF-ID State Reason"),
        ("show lldp neighbors detail", "Total entries displayed: 0"),
        (
            "show lldp neighbors",
            "Device ID Local Intf Hold-time Capability Port ID\n"
            "Total entries displayed: 0",
        ),
        (
            "show vlan",
            (
                Path(__file__).parent
                / "parsers/aci/show_vlan/002_spine_n9k_c9332c/input.txt"
            ).read_text(),
        ),
    ],
)
def test_empty(command: str, text: str) -> None:
    """Only complete empty replies should be treated as absent."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("aci", command, text)


def test_bad_row() -> None:
    """A malformed row must not be mistaken for an empty table."""
    with pytest.raises(ParseError):
        Muninn().parse("aci", "show vpc", "vPC status\nunexpected row")
