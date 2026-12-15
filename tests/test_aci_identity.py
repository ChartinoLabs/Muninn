"""Check collisions by reusing captured rows with overlapping identifiers."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

ACI = Path(__file__).parent / "parsers/aci"


def test_multiple_chassis() -> None:
    """Two remote chassis advertising the same port can share a local port."""
    capture = ACI / "show_lldp_neighbors_detail/002_spine_n9k_c9332c/input.txt"
    text = capture.read_text().replace(
        "Local Port id: Eth1/2\n", "Local Port id: Eth1/1\n"
    )
    result = Muninn().parse("aci", "show lldp neighbors detail", text)
    row = result["neighbors"]["Ethernet1/1"]
    assert row["system_name"] == "example-fabric-leaf-0201"
    other = row["other_peers"]["0000.5e00.53c3"]["Ethernet1/50"]
    assert other["system_name"] == "example-fabric-leaf-0202"


def test_multiple_ports() -> None:
    """The same peer may advertise two remote ports on a shared segment."""
    capture = ACI / "show_lldp_neighbors/002_spine_n9k_c9332c/input.txt"
    lines = capture.read_text().splitlines()
    lines.insert(4, lines[4].replace("Eth1/50", "Eth1/51"))
    result = Muninn().parse("aci", "show lldp neighbors", "\n".join(lines))
    row = result["neighbors"]["Ethernet1/1"]["example-fabric-leaf-0201"]
    assert row["port_id"] == "Ethernet1/50"
    assert row["other_ports"]["Ethernet1/51"]["hold_time"] == 120


def test_repeated_tenant() -> None:
    """Merge physical ports across local IDs for a common tenant object."""
    capture = ACI / "show_vlan/003_wrapped_tenant/input.txt"
    text = capture.read_text().replace(":aci-demo-db", ":aci-demo-app")
    text = text.replace(
        "Eth1/7\n      :aci-demo-app", "Eth1/8, Po22\n      :aci-demo-app", 1
    )
    result = Muninn().parse("aci", "show vlan", text)
    group = result["tenant_vlans"]["aci-demo:aci-demo-applicatoin:aci-demo-app"]
    assert group["ethernet_ports"] == ["Ethernet1/7", "Ethernet1/8"]
    assert group["port_channel_count"] == 1


def test_mgmt_scope() -> None:
    """Ignore policy from other interfaces if the switch returns a VRF dump."""
    folder = ACI / "show_ip_interface_mgmt0/001_management"
    text = (folder / "input.txt").read_text()
    other = text.replace("mgmt0,", "vlan123,").replace("1500 bytes", "9000 bytes")
    other = other.replace('"management"', '"tenant:example"')
    result = Muninn().parse("aci", "show ip interface mgmt0", other + text + other)
    assert result["ip_mtu"] == 1500
    assert result["vrf"] == "management"


def test_duplicate_location() -> None:
    """Padded and unpadded copies of a location must not overwrite one another."""
    folder = ACI / "show_inventory/001_chassis"
    text = (folder / "input.txt").read_text()
    with pytest.raises(ParseError, match="Repeated inventory location"):
        Muninn().parse(
            "aci", "show inventory", text + text.replace("Chassis", "Chassis ")
        )
