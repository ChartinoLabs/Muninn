"""Check paths which cannot be identified by their next hop alone."""

from pathlib import Path

from muninn.parsers.cisco_iosxr.show_bgp_tables import (
    ShowBgpVrfIpv4UnicastParser,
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
    for rows, preferences in [
        ([row, other, row], [150, 175, 150]),
        ([other, row, row], [175, 150, 150]),
    ]:
        parsed = ShowBgpVrfIpv4UnicastParser.parse(output.replace(row, "\n".join(rows)))
        paths = parsed["routes"]["10.1.2.1/32"]["10.1.0.2"]
        assert [path["local_preference"] for path in paths] == preferences
