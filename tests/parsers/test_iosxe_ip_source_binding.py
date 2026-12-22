"""Exercise IP source binding identity and leases."""

import pytest

from muninn import ParseError
from muninn.parsers.iosxe.show_ip_source_binding import ShowIpSourceBindingParser


def test_multiple_addresses_per_client() -> None:
    """Keep both IP addresses and interpret leases independently of type."""
    result = ShowIpSourceBindingParser.parse(
        """02:00:00:00:00:10 192.0.2.10 0 static 10 Ethernet0/3
02:00:00:00:00:10 192.0.2.11 infinite dhcp-snooping 10 Ethernet0/3
Total number of bindings: 2"""
    )
    assert result["interfaces"]["Ethernet0/3"]["vlans"]["10"]["02:00:00:00:00:10"] == {
        "192.0.2.10": {"type": "static", "lease": 0},
        "192.0.2.11": {"type": "dhcp-snooping", "lease": "infinite"},
    }


def test_duplicate_source_binding() -> None:
    """Reject a repeated interface, VLAN, MAC and IP."""
    row = "02:00:00:00:00:10 192.0.2.10 infinite static 10 Ethernet0/3"
    with pytest.raises(ParseError, match="Duplicate source binding"):
        ShowIpSourceBindingParser.parse(f"{row}\n{row}\nTotal number of bindings: 2")


def test_no_source_bindings() -> None:
    """Keep the printed zero without inventing an interface."""
    assert ShowIpSourceBindingParser.parse("Total number of bindings: 0") == {
        "total_bindings": 0
    }
