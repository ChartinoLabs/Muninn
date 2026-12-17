"""Test the NX-OS fabric parsers at the public runtime boundary."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers" / "nxos"
SVI = "show fabric forwarding internal svi-info"
L2 = "show consistency-checker l2 module 1"
BGP = "show bgp internal vrf BLUE route-target"


@pytest.mark.parametrize("command", [SVI, SVI + " vlan 101", L2, BGP])
def test_empty_and_invalid(command: str) -> None:
    """Distinguish blank replies from unrecognized output."""
    runtime = Muninn()
    with pytest.raises(EmptyOutputError):
        runtime.parse("nxos", command, " \n")
    with pytest.raises(ParseError):
        runtime.parse("nxos", command, "Invalid unit number")


def test_failed_check() -> None:
    """Mutate the captured abort to exercise failed and passed results."""
    path = FIXTURES / L2.replace(" ", "_") / "001_aborted/input.txt"
    failed = path.read_text().replace("ABORTED", "FAILED")
    second = (
        failed.splitlines()[-1]
        .replace("Consistency", "VLAN")
        .replace("FAILED", "PASSED")
    )
    result = Muninn().parse("nxos", L2, failed + second)
    assert result["checks"] == {
        "Consistency Check": {"status": "FAILED"},
        "VLAN Check": {"status": "PASSED"},
    }
    assert len(result["diagnostics"]) == 3
    with pytest.raises(ParseError):
        Muninn().parse("nxos", L2, failed + failed)


def test_svi_compound_fields() -> None:
    """Check optional topology flags and reject duplicate VLANs."""
    path = FIXTURES / SVI.replace(" ", "_") / "001_anycast_gateways/input.txt"
    text = path.read_text()
    modified = text.replace(": 101\n", ": 101(0x10)\n", 1)
    row = Muninn().parse("nxos", SVI, modified)["vlans"]["101"]
    assert row["topology_flags"] == "0x10"
    assert row["if_index"] == 0x09010065
    assert row["suppress_arp"] is False
    with pytest.raises(ParseError):
        Muninn().parse("nxos", SVI, text + text)


def test_target_boundaries() -> None:
    """Allow empty tables and reject repeated targets or unscoped members."""
    path = FIXTURES / BGP.replace(" ", "_") / "001_tenant/input.txt"
    header, rest = path.read_text().split("\n", 1)
    runtime = Muninn()
    assert runtime.parse("nxos", BGP, header)["route_targets"] == {}
    for invalid in (header + "\n" + rest + rest, header + "\n" + rest.splitlines()[-1]):
        with pytest.raises(ParseError):
            runtime.parse("nxos", BGP, invalid)
