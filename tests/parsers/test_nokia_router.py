"""Edge cases based on the SR OS router captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.runtime import Muninn


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "nokia_sros" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show router bgp summary", "0/0/16993 (LinkState)"),
        ("show router bgp routes vpn-ipv4", "10.11.5.5"),
        ("show router isis interface", "R1_R3"),
        ("show router ldp interface", "ipv6"),
        ("show router mpls interface", "GREEN"),
        ("show router mpls lsp", "10.10.10.2"),
        ("show router ospf interface", "TO_R1"),
        ("show router pim interface", "192.0.2.42"),
        ("show router rsvp interface", "TO_R4"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, marker: str) -> None:
    """An invalid data row among valid rows must be reported."""
    lines = _capture(command).splitlines()
    index = next(i for i, line in enumerate(lines) if marker in line)
    lines[index] = "  broken row"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("nokia_sros", command, "\n".join(lines))


@pytest.mark.parametrize(
    ("command", "old", "duplicate"),
    [
        ("show router isis interface", "R1_R3", "R1_R2"),
        ("show router ldp interface", "ipv6", "ipv4"),
        ("show router bgp summary", "FlowIPv6", "FlowIPv4"),
        ("show router bgp summary", "10.42.255.30", "187.28.156.170"),
    ],
)
def test_duplicate_key(runtime: Muninn, command: str, old: str, duplicate: str) -> None:
    """Reject duplicate identifiers within the same scope."""
    text = _capture(command).replace(old, duplicate, 1)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nokia_sros", command, text)


def test_partial_peer(runtime: Muninn) -> None:
    """Keep dotted AS numbers and an unfamiliar state without a send row."""
    command = "show router bgp summary"
    text = _capture(command).replace("AS:1234", "AS:1.101")
    text = text.replace("Idle\n                            0    0", "Down (disabled)")
    result = runtime.parse("nokia_sros", command, text)
    assert result["autonomous_system"] == result["local_as"] == "1.101"
    peer = result["neighbors"]["10.42.255.30"]
    assert peer["state"] == "Down (disabled)"
    assert "packets_sent" not in peer and "address_families" not in peer


def test_multiple_paths(runtime: Muninn) -> None:
    """Keep both paths when the same VPN prefix appears twice."""
    command = "show router bgp routes vpn-ipv4"
    text = _capture(command).replace("192.0.2.14/32", "192.0.2.4/32")
    family = runtime.parse("nokia_sros", command, text)["address_families"]["VPN-IPv4"]
    paths = family["route_distinguishers"]["65500:11"]["192.0.2.4/32"]
    assert [path["next_hop"] for path in paths] == ["10.11.5.5", "192.0.2.2"]


def test_bad_bandwidth(runtime: Muninn) -> None:
    """A bad counter reports the entire row including the interface name."""
    command = "show router rsvp interface"
    text = _capture(command).replace("10000", "invalid", 1)
    with pytest.raises(ParseError, match="TO_IOSXR.*invalid"):
        runtime.parse("nokia_sros", command, text)
