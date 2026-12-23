"""IOS-XR IGMP and MLD interface output isn't dropped line by line."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr"


@pytest.mark.parametrize("protocol", ["igmp", "mld"])
def test_unknown_line_raises(protocol: str) -> None:
    """A line the parser doesn't know raises instead of being ignored."""
    fixture = next((FIXTURES / f"show_{protocol}_interface").glob("*_local_querier"))
    output = (fixture / "input.txt").read_text()
    edited = output.replace("IGMP_AFD is", "NEW_AFD is", 1)
    assert edited != output
    muninn = Muninn()
    with pytest.raises(ParseError, match="NEW_AFD is"):
        muninn.parse("ios-xr", f"show {protocol} interface", edited)
    assert muninn.parse(
        "ios-xr", f"show {protocol} interface", output + "RP/0/RP0/CPU0:pe1#\n"
    ) == muninn.parse("ios-xr", f"show {protocol} interface", output)
