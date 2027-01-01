"""Tests for advertised paths on IOS."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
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


def test_misaligned_advertisements(runtime: Muninn) -> None:
    """Keep the entire next hop and AS path when both start early."""
    # Genie iosxe ShowBgpAllNeighborsAdvertisedRoutes, golden_output6_output.txt.
    # The edited addresses make this a table example for the registered command.
    output = """R4_iosv#show bgp all neighbors 10.106.101.1 advertised-routes
For address family: IPv4 Unicast
BGP table version is 1531435, local router ID is 10.250.102.43
Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,
              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter,
              x best-external, a additional-path, c RIB-compressed,
Origin codes: i - IGP, e - EGP, ? - incomplete
RPKI validation codes: V valid, I invalid, N Not found

     Network          Next Hop            Metric LocPrf Weight Path
 *>  10.1.17.0/24     192.168.14.52          5288             0 65114 ?
 *>  10.1.94.17/32   192.168.12.168           0             0 65115.1 i
 *>  10.1.94.18/32   192.168.12.168           0             0 65115.1 65115.1 65115.1 i\
"""
    result = runtime.parse(
        "iosxe", "show ip bgp neighbors 10.106.101.1 advertised-routes", output
    )
    routes = result["routes"]
    assert set(routes) == {"10.1.17.0/24", "10.1.94.17/32", "10.1.94.18/32"}
    assert routes["10.1.17.0/24"][0]["next_hop"] == "192.168.14.52"
    for network, path in (
        ("10.1.94.17/32", "65115.1"),
        ("10.1.94.18/32", "65115.1 65115.1 65115.1"),
    ):
        assert routes[network] == [
            {
                "status_codes": "*>",
                "next_hop": "192.168.12.168",
                "metric": 0,
                "weight": 0,
                "path": path,
                "origin": "i",
            }
        ]


def test_unreadable_advertisement(runtime: Muninn) -> None:
    """A malformed row with status codes must not leave a partial table."""
    capture = (
        Path(__file__).parent
        / "ios/show_ip_bgp_neighbors_advertised-routes/010_iosv/input.txt"
    )
    output = capture.read_text().replace("10.142.0.0/24", "bad-network")
    with pytest.raises(ParseError, match="Invalid advertised route.*bad-network"):
        runtime.parse("ios", "show ip bgp neighbors advertised-routes", output)
