"""IOS-XR OSPF interfaces keep neighbors printed with a note."""

from pathlib import Path

import pytest

from muninn import Muninn

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr"


@pytest.mark.parametrize(
    "note", ["(Designated Router)", "(Backup Designated Router)", "(Hello suppressed)"]
)
@pytest.mark.parametrize(
    ("command", "directory"),
    [
        ("show ospf interface", "show_ospf_interface"),
        ("show ospfv3 interface", "show_ospfv3_interface"),
    ],
)
def test_neighbor_with_note(command: str, directory: str, note: str) -> None:
    """The note after a neighbor's router ID doesn't change the result."""
    output = next(
        text
        for path in sorted((FIXTURES / directory).glob("*/input.txt"))
        if "Adjacent with neighbor" in (text := path.read_text())
    )
    noted = "\n".join(
        f"{line.rstrip()}  {note}" if "Adjacent with neighbor" in line else line
        for line in output.splitlines()
    )
    muninn = Muninn()
    assert muninn.parse("ios-xr", command, noted) == muninn.parse(
        "ios-xr", command, output
    )
