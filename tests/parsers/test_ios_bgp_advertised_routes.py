"""Tests for advertised paths on IOS."""

from pathlib import Path

from muninn.runtime import Muninn


def test_identical_advertisements(runtime: Muninn) -> None:
    """Even identical paths occupy separate rows for the addressed command."""
    capture = (
        Path(__file__).parent
        / "ios/show_ip_bgp_neighbors_advertised-routes/002_same_next_hop/input.txt"
    )
    output = capture.read_text().replace("4000000000", "   1762560")
    result = runtime.parse(
        "ios", "show ip bgp neighbors 10.169.197.252 advertised-routes", output
    )
    paths = result["routes"]["11.222.33.123/29"]
    assert [path["metric"] for path in paths] == [1762560, 1762560]
