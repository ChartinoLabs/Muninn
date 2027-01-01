"""NX-OS and ACI transceiver replies that hold no transceiver or a repeated port."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers"


@pytest.mark.parametrize("os", ["nxos", "aci"])
@pytest.mark.parametrize("ports", [1, 54])
def test_no_transceiver_is_empty(os: str, ports: int) -> None:
    """A switch with only empty ports has nothing to report, however many it has."""
    output = "\n".join(
        f"Ethernet1/{port}\n    transceiver is not present\n"
        for port in range(1, ports + 1)
    )
    with pytest.raises(EmptyOutputError):
        Muninn().parse(os, "show interface transceiver", output)


def test_repeated_port_is_an_error() -> None:
    """A second block for a port never replaces the first one."""
    fixture = FIXTURES / "nxos/show_interface_transceiver/004_400g/input.txt"
    output = fixture.read_text().replace("Ethernet1/36", "Ethernet1/35")
    with pytest.raises(ParseError, match="Duplicate transceiver interface"):
        Muninn().parse("nxos", "show interface transceiver", output)


def test_unknown_lines_are_skipped() -> None:
    """A line from a newer release leaves the other fields as they are."""
    fixture = FIXTURES / "nxos/show_interface_transceiver_details/002_alarms_and_lanes"
    output = (fixture / "input.txt").read_text()
    command = "show interface transceiver details"
    changed = output.replace(
        "    number of lanes", "    new field 7\n    number of lanes"
    )
    assert changed != output
    assert Muninn().parse("nxos", command, changed) == Muninn().parse(
        "nxos", command, output
    )
