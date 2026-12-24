"""Check IOS-XE MPLS grouping and invalid rows."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.os import OS
from muninn.runtime import Muninn

_FIXTURES = Path(__file__).parent / "iosxe"


def test_multiple_local_identifiers_in_one_vrf() -> None:
    """The VRF alone does not identify a discovery block."""
    path = _FIXTURES / "show_mpls_ldp_discovery_all/001_multiple_vrfs/input.txt"
    output = path.read_text().replace("VRF vpn2:", "VRF vpn1:")
    result = Muninn.parse(OS.CISCO_IOSXE, "show mpls ldp discovery all", output)
    assert set(result["vpn1"]) == {"10.94.0.2:0", "10.64.0.2:0"}


@pytest.mark.parametrize(
    ("command", "case", "marker"),
    [
        ("ldp bindings", "001_multiple_peers", "remote binding:"),
        ("ldp discovery", "001_targeted_hellos", "LDP Id:"),
        ("ldp igp sync", "001_basic", "FastEthernet0/0/0:"),
        ("traffic-eng tunnels brief", "001_multiple_heads", "R3_t100"),
    ],
)
def test_bad_mpls_rows(command: str, case: str, marker: str) -> None:
    """Reject both malformed rows and repeated identifiers."""
    command = f"show mpls {command}"
    path = _FIXTURES / command.replace(" ", "_") / case / "input.txt"
    output = path.read_text()
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn.parse(OS.CISCO_IOSXE, command, output.replace(row, "unreadable", 1))
    duplicate = output.replace(row, f"{row}\n{row}", 1)
    if command.endswith("igp sync"):
        duplicate = output + "\n" + row
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse(OS.CISCO_IOSXE, command, duplicate)


def test_interface_and_prefix_without_a_peer() -> None:
    """A neighbor that is down leaves its hello source and local label in place."""
    path = _FIXTURES / "show_mpls_ldp_discovery_all/001_multiple_vrfs/input.txt"
    output = path.read_text()
    row = next(line for line in output.splitlines() if "LDP Id:" in line)
    result = Muninn.parse(
        OS.CISCO_IOSXE,
        "show mpls ldp discovery all",
        output.replace(row + "\n", "", 1),
    )
    sources = [
        source
        for identifiers in result.values()
        for discovery in identifiers.values()
        for source in discovery["interfaces"].values()
    ]
    assert [source for source in sources if "peers" not in source]

    path = _FIXTURES / "show_mpls_ldp_bindings_all/001_multiple_vrfs/input.txt"
    output = path.read_text()
    row = next(line for line in output.splitlines() if "remote binding:" in line)
    result = Muninn.parse(
        OS.CISCO_IOSXE,
        "show mpls ldp bindings all",
        output.replace(row + "\n", "", 1),
    )
    assert result["default"]["10.0.0.0/24"] == {
        "revision": 4,
        "local_label": "imp-null",
    }
