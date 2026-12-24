"""Rows that the IOS-XE 'show endpoint-tracker' parsers can't read."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

PARSERS = Path(__file__).parent / "parsers/iosxe"


@pytest.mark.parametrize(
    ("command", "fixture", "old"),
    [
        ("", "show_endpoint-tracker/003_group_down", "Down "),
        (
            " tracker-group",
            "show_endpoint-tracker_tracker-group/005_one_down_and",
            "DOWN(UP AND DOWN)",
        ),
        (" records", "show_endpoint_tracker_records/001_basic", "          static"),
        (" static-route", "show_endpoint_tracker_static_route/001_basic", "UP"),
    ],
)
def test_unreadable_row_is_an_error(command: str, fixture: str, old: str) -> None:
    """A row in another form isn't left out."""
    output = (PARSERS / fixture / "input.txt").read_text()
    assert old in output
    with pytest.raises(ParseError, match="Unreadable"):
        Muninn().parse(
            "iosxe", f"show endpoint-tracker{command}", output.replace(old, " ? ", 1)
        )


@pytest.mark.parametrize("os_name", ["ios", "iosxe"])
def test_only_the_heading_alone_means_no_trackers(os_name: str) -> None:
    """Unrecognized text isn't reported as an empty table."""
    output = (PARSERS / "show_endpoint-tracker/002_group_up/input.txt").read_text()
    heading = output.splitlines()[0]
    command = "show endpoint-tracker"
    for text in (heading, f"R1#{command}\n{heading}\nR1#"):
        assert Muninn().parse(os_name, command, text) == {"interfaces": {}}
    for text in ("unrecognized text", f"{heading}\nunrecognized text", "R1#"):
        with pytest.raises(ParseError):
            Muninn().parse(os_name, command, text)
