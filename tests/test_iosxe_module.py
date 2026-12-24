"""Tests for show module rows no capture covers."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

CAPTURE = Path(__file__).parent / "parsers/iosxe/show_module/001_basic/input.txt"


def test_unreadable_row_raises() -> None:
    """A version row with too few values isn't skipped."""
    output = CAPTURE.read_text()
    row = (
        "3   9077.EE4D.9700 to 9077.EE4D.977F 1.1  17.8.1r       S2C                ok"
    )
    assert row in output
    with pytest.raises(ParseError, match="Invalid module row"):
        Muninn().parse("iosxe", "show module", output.replace(row, "3   ok"))
