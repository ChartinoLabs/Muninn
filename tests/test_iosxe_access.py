"""IOS-XE DHCP pool names and device-tracking observations."""

from muninn import Muninn


def test_ip_dhcp_pool_name_with_spaces() -> None:
    """Keep the complete pool name as the key."""
    result = Muninn().parse(
        "ios-xe", "show ip dhcp pool", "Pool VLAN 10 DATA :\n Total addresses : 254"
    )
    assert result == {"VLAN 10 DATA": {"ranges": {}, "total_addresses": 254}}


def test_device_tracking_database_repeated_age() -> None:
    """Equal ages must not merge observations or change their order."""
    result = Muninn().parse(
        "ios-xe",
        "show device-tracking database",
        "ARP 192.168.0.11 aabb.0000.0191 Et0/1 2000 0005 10mn STALE try 0 1554 s\n"
        "ARP 192.168.0.11 aabb.0000.0191 Et0/1 2000 0005 10mn STALE try 0 1411 s",
    )
    bindings = result["vlans"]["2000"]["192.168.0.11"]
    assert [(row["age"], row["time_left"]) for row in bindings] == [
        ("10mn", "try 0 1554 s"),
        ("10mn", "try 0 1411 s"),
    ]
