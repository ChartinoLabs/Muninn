"""Empty and multi-client IOS-XE switching responses."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn


@pytest.mark.parametrize(
    ("command", "response"),
    [
        ("show spanning-tree mst", "% Switch is not in mst mode"),
        (
            "show spanning-tree vlan 1002",
            "Spanning tree instance(s) for vlan 1002 does not exist.",
        ),
        (
            "show spanning-tree interface Port-channel2",
            "no spanning tree info available for Port-channel2",
        ),
        ("show vlans", "No Virtual LANs configured."),
        (
            "show udld neighbors",
            "Port  Device Name  Device ID  Port ID  Neighbor State\n"
            "---- --- --- --- ---\n"
            "Total number of bidirectional entries displayed: 0",
        ),
        ("show interfaces trunk", "Port   Mode  Encapsulation Status Native vlan"),
        (
            "show interfaces counters",
            "Port InOctets InUcastPkts InMcastPkts InBcastPkts",
        ),
        ("show interfaces status", "Port Name Status Vlan Duplex Speed Type"),
        ("show errdisable detect", "ErrDisable Reason Detection Mode\n--- --- ---"),
        (
            "show ip dhcp snooping binding",
            "MacAddress IpAddress Lease(sec) Type VLAN Interface",
        ),
        ("show lldp", "Global LLDP Information:"),
        ("show cdp interface", "% CDP is not running"),
        ("show cdp interface", "% CDP is not enabled"),
        ("show udld", "Not active"),
    ],
)
def test_empty_switching(command: str, response: str) -> None:
    """A recognized empty table should not be a parsing failure."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("ios-xe", command, response)


def test_shared_segment() -> None:
    """Keep both remote ports and multiple devices on one local interface."""
    fixture = (
        Path(__file__).parent
        / "parsers/iosxe/show_udld_neighbors/011_iol_final/input.txt"
    )
    output = fixture.read_text().replace("Et0/2", "Et0/1", 1)
    peer = output.splitlines()[2].replace("2039881", "peer2")
    output = output.replace("Total number", f"{peer}\n\nTotal number").replace(
        "displayed: 2", "displayed: 3"
    )
    result = Muninn().parse("ios-xe", "show udld neighbors", output)
    peers = result["neighbors"]["Ethernet0/1"]
    assert set(peers["2039881"]) == {"Ethernet0/1", "Ethernet0/2"}
    assert peers["peer2"]["Ethernet0/1"]["device_name"] == "peer2"
    assert result["total_bidirectional_entries"] == 3


def test_trunk_tables_by_port() -> None:
    """Independent VLAN sections can wrap or list ports in another order."""
    result = Muninn().parse(
        "ios-xe",
        "show interfaces trunk",
        "Po1 on 802.1q trunking 10\nPo2 auto 802.1q trunking 1\n"
        "Port  Vlans allowed on trunk\nPo2   none\nPo1  1-5,10,\n      20,99\n"
        "Port  Vlans in spanning tree forwarding state and not pruned\nPo1  10\n",
    )
    ports = result["interfaces"]
    assert ports["Port-channel1"]["allowed_vlans"] == ["1-5", "10", "20", "99"]
    assert ports["Port-channel1"]["forwarding_vlans"] == ["10"]
    assert ports["Port-channel2"]["allowed_vlans"] == []
    assert "forwarding_vlans" not in ports["Port-channel2"]


def test_stackwise_link_continuation() -> None:
    """A link number without a switch number starts a new link on that switch."""
    fixture = (
        Path(__file__).parent
        / "parsers/iosxe/show_stackwise-virtual/001_basic/input.txt"
    )
    # Hand-made variation on the hardware fixture, moving one port to link 2.
    reply = fixture.read_text().replace(
        "                                HundredGigE1/0/52",
        "        2                       HundredGigE1/0/52",
    )
    result = Muninn().parse("ios-xe", "show stackwise-virtual", reply)
    assert result["switches"]["1"]["links"] == {
        "1": {"ports": ["HundredGigabitEthernet1/0/51"]},
        "2": {"ports": ["HundredGigabitEthernet1/0/52"]},
    }
