"""Duplicate product roles in IOS-XE license reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


@pytest.mark.parametrize(
    "heading", ["Trust Code Installed:", "HA UDI List:", "Overall status:"]
)
def test_duplicate_license_role(runtime: Muninn, heading: str) -> None:
    """Each table rejects a second Active row for the same serial number."""
    capture = Path(__file__).parent / "iosxe/show_license_all/005_supervisors/input.txt"
    before, after = capture.read_text().split(heading)
    output = before + heading + after.replace("Standby:", "Active:", 1)
    with pytest.raises(ParseError, match="Duplicate entry: Active:.*FXS2119Q2U7"):
        runtime.parse("iosxe", "show license all", output)
