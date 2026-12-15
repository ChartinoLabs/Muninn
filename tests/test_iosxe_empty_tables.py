"""Empty IOS-XE routing tables and inactive processes."""

import pytest

from muninn import EmptyOutputError, Muninn


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        (
            "show ip route isis",
            "Codes: L - local, C - connected\n       i - IS-IS\n\n"
            "Gateway of last resort is not set",
        ),
        (
            "show ip route vrf BLUE",
            "Routing Table: BLUE\nGateway of last resort is not set",
        ),
        (
            "show ip bgp",
            "Network          Next Hop            Metric LocPrf Weight Path",
        ),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% Unknown VRF"),
        ("show bgp vpnv6 unicast vrf BLUE summary", "% BGP not active"),
        (
            "show bgp vpnv6 unicast vrf BLUE summary",
            "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd",
        ),
        (
            "show ip arp vrf BLUE",
            "Protocol Address Age (min) Hardware Addr Type Interface\n"
            "<redacted>\n<redacted>",
        ),
        ("show bgp all detail", "% BGP not running"),
        ("show isis database", "% IS-IS not running"),
    ],
)
def test_empty_table(command: str, reply: str) -> None:
    """Header-only tables have no observations."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("ios-xe", command, reply)
