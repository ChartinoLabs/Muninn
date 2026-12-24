"""IOS-XE power supply rows in a form no capture has shown."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

CAPTURE = Path(__file__).parent / "parsers/iosxe/show_power/003_no_supplies/input.txt"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("-------  -----\n", "-------  -----\n1A  unfamiliar supply row\n"),
        ("0          660        0", "0          660         "),
    ],
)
def test_unreadable_rows_are_errors(old: str, new: str) -> None:
    """A supply or summary row isn't left out."""
    output = CAPTURE.read_text()
    assert old in output
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", "show power", output.replace(old, new, 1))


def test_unreadable_module_lines_are_errors() -> None:
    """A power module line isn't left out."""
    output = (CAPTURE.parents[1] / "005_router_modules/input.txt").read_text()
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", "show power", output.replace("0 Watts", "unfamiliar"))
