"""IOS-XE license layouts seen on devices whose output can't be shared.

Each test edits a real capture to the reported layout.
"""

import re
from pathlib import Path

from muninn import Muninn

PARSERS = Path(__file__).parent / "parsers/iosxe"


def test_license_conversion_status_is_kept_apart() -> None:
    """The section has a Status of its own, after the authorization section."""
    capture = (PARSERS / "show_license_status/002_registration/input.txt").read_text()
    section = "License Conversion:\n  Automatic Conversion Enabled: True\n"
    output = capture.replace(
        "Export Authorization Key:",
        section + "  Status: Not started\n\nExport Authorization Key:",
    )

    result = Muninn().parse("iosxe", "show license status", output)

    assert result.pop("license_conversion") == {
        "automatic_conversion_enabled": "True",
        "status": "Not started",
    }
    assert result == Muninn().parse("iosxe", "show license status", capture)


def test_heading_with_only_a_license_name() -> None:
    """The name in parentheses is the key, and there is no separate license field."""
    capture = (PARSERS / "show_license_usage/002_restricted/input.txt").read_text()
    parse = Muninn().parse
    expected = parse("iosxe", "show license usage", capture)
    output, count = re.subn(r"(?m)^\S.* (\([^()]+\):)$", r"\1", capture)
    output, blanked = re.subn(r"(?m)^(  Description:).*$", r"\1 ", output)
    assert count == blanked == len(expected["license_usage"])
    for entry in expected["license_usage"].values():
        del entry["license"], entry["description"]

    assert parse("iosxe", "show license usage", output) == expected
