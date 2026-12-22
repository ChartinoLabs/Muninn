"""Check IOS-XE EIGRP neighbor grouping."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.parsers.iosxe.show_ipv6_eigrp_neighbors_detail import (
    ShowIpv6EigrpNeighborsDetailParser,
)


def test_ipv6_neighbor_before_as_heading() -> None:
    """A neighbor without an AS heading cannot be assigned to an AS."""
    capture = (
        Path(__file__).parent
        / "iosxe/show_ipv6_eigrp_neighbors_detail/002_wrapped_neighbors/input.txt"
    )
    output = capture.read_text().partition("Neighbors for AS(100)\n")[2]

    with pytest.raises(ParseError, match="neighbor row before AS heading") as exc:
        ShowIpv6EigrpNeighborsDetailParser.parse(output)
    assert isinstance(exc.value.__cause__, ValueError)
