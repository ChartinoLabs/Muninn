"""Check paths which cannot be identified by their next hop alone."""

from pathlib import Path
from typing import cast

from muninn.parsers.cisco_iosxr.show_bgp_tables import (
    ShowBgpVrfIpv4UnicastParser,
    UnicastResult,
)

CAPTURE = (
    Path(__file__).parent
    / "parsers/cisco_iosxr/show_bgp_vrf_ipv4_unicast/001_xrd/input.txt"
)


def test_repeated_next_hop() -> None:
    """Repeated next hops survive, even if identical or displayed in reverse order."""
    output = CAPTURE.read_text()
    row = next(line for line in output.splitlines() if line.startswith("*>i"))
    other = row.replace("150", "175")
    first = output.replace(row, "\n".join([row, other, row]))
    second = output.replace(row, "\n".join([other, row, row]))
    parsed = cast(UnicastResult, ShowBgpVrfIpv4UnicastParser.parse(first))
    assert parsed == ShowBgpVrfIpv4UnicastParser.parse(second)
    paths = parsed["routes"]["10.1.2.1/32"]["10.1.0.2"]
    assert [path["local_preference"] for path in paths.values()] == [150, 150, 175]
