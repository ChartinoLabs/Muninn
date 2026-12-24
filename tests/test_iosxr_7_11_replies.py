"""IOS-XR 7.11 output that the parsers must not skip or guess at."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

PARSERS = Path(__file__).parent / "parsers/cisco_iosxr"
POLICE = "show lpts pifib hardware police location 0/0/CPU0"
SUMMARY = "show l2vpn bridge-domain summary"


@pytest.mark.parametrize(
    ("command", "fixture", "old", "new"),
    [
        (
            POLICE,
            "show_lpts_pifib_hardware_police_location/002_xrv9000",
            "Fragment             low ",
            "Fragment             ?   ",
        ),
        (
            POLICE,
            "show_lpts_pifib_hardware_police_location/002_xrv9000",
            "Fragment    ",
            "PM-TWAMP-NPU",
        ),
        (SUMMARY, "show_l2vpn_bridge-domain_summary/002_wrapped_counts", "ACs: 0", "?"),
        (
            SUMMARY,
            "show_l2vpn_bridge-domain_summary/002_wrapped_counts",
            "Unresolved",
            "Unfamiliar",
        ),
    ],
)
def test_unreadable_values_are_errors(
    command: str, fixture: str, old: str, new: str
) -> None:
    """A row or count in another form isn't left out."""
    output = (PARSERS / fixture / "input.txt").read_text()
    assert old in output
    with pytest.raises(ParseError):
        Muninn().parse("iosxr", command, output.replace(old, new, 1))


def test_only_the_plain_command_implies_a_family() -> None:
    """The all-families command needs a heading for each family."""
    output = (
        PARSERS / "show_bgp_nexthops/001_route_without_status/input.txt"
    ).read_text()
    with pytest.raises(ParseError):
        Muninn().parse("iosxr", "show bgp all all nexthops", output)
    with pytest.raises(ParseError):
        Muninn().parse("iosxr", "show bgp nexthops", "unrecognized text")
