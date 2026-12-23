"""Package lines in IOS-XR 'show install commit summary'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

COMMAND = "show install commit summary"
OUTPUT = (
    Path(__file__).parent
    / "parsers/cisco_iosxr/show_install_commit_summary/002_counted_packages/input.txt"
).read_text()


def test_packages_without_version() -> None:
    """Bare names, as printed by 'show install active', follow the boot image."""
    output = OUTPUT.rstrip() + "\n        ncs5500-mcast-3.0.0.0-r732\n"
    packages = Muninn().parse("iosxr", COMMAND, output)["committed_packages"]
    assert packages == {
        "xrv9k-xr-7.11.1": {"version": "7.11.1", "boot_image": True},
        "ncs5500-mcast-3.0.0.0-r732": {},
    }


def test_unreadable_package_is_an_error() -> None:
    """A package line in another form isn't skipped."""
    with pytest.raises(ParseError, match="Invalid committed package"):
        Muninn().parse("iosxr", COMMAND, OUTPUT.rstrip() + "\n        one two\n")
