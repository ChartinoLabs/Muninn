"""IOS-XR PIM tables never skip a row they can't read."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr"


@pytest.mark.parametrize(
    ("command", "fixture", "old", "new"),
    [
        (
            "show pim ipv4 interface",
            "show_pim_ipv4_interface/002_dr_states",
            "this system",
            "unknown text",
        ),
        (
            "show pim ipv4 neighbor",
            "show_pim_ipv4_neighbor/001_basic",
            "BVI10 ",
            "BVI10 extra ",
        ),
    ],
)
def test_unreadable_row_is_an_error(
    command: str, fixture: str, old: str, new: str
) -> None:
    """Raise an error for one unreadable row among readable ones."""
    output = (FIXTURES / fixture / "input.txt").read_text()
    assert old in output
    with pytest.raises(ParseError, match="Unrecognized PIM"):
        Muninn().parse("ios-xr", command, output.replace(old, new, 1))
