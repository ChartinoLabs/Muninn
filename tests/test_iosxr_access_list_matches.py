"""Hit counters in IOS-XR 'show access-lists'."""

from pathlib import Path

import pytest

from muninn import Muninn

PARSERS = Path(__file__).parent / "parsers/cisco_iosxr"


@pytest.mark.parametrize(
    ("suffix", "matches"), [(" (12 matches)", 12), (" (1 match)", 1)]
)
def test_ipv4_matches(suffix: str, matches: int) -> None:
    """The counter is a number and not part of the match text."""
    path = PARSERS / "show_access-lists_afi-all/001_ipv4_and_ipv6/input.txt"
    output = path.read_text()
    rule = "permit tcp any any eq ssh"
    output = output.replace(rule, rule + suffix)
    lists = Muninn().parse("iosxr", "show access-lists afi-all", output)["access_lists"]
    rules = lists["ipv4"]["ipv4_acl"]
    assert rules["20"]["match"] == "any any eq ssh"
    assert rules["20"]["matches"] == matches
    assert "matches" not in rules["10"]


def test_ethernet_services_matches() -> None:
    """Ethernet services lists print the counter the same way."""
    path = (
        PARSERS / "show_access-lists_ethernet-services/001_ethernet_addresses_and"
        "/input.txt"
    )
    output = path.read_text().replace("vlan 10", "vlan 10 (9500374 matches)")
    lists = Muninn().parse("iosxr", "show access-lists ethernet-services", output)
    rule = lists["access_lists"]["ethernet-services"]["mac_acl"]["30"]
    assert rule["match"] == "host 0000.0000.0000 host 0000.0000.0000 vlan 10"
    assert rule["matches"] == 9500374
