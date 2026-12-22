"""Check table boundaries in NX-OS BGP flap statistics."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.parsers.nxos.show_bgp_all_dampening_flap_statistics import (
    ShowBgpAllDampeningFlapStatisticsParser,
)


def test_blank_network_before_first_path_in_table() -> None:
    """A continuation cannot use a network from another table."""
    capture = (
        Path(__file__).parent
        / "nxos/show_bgp_all_dampening_flap-statistics"
        / "001_route_distinguishers/input.txt"
    )
    output = "\n".join(
        line
        for line in capture.read_text().splitlines()
        if not line.startswith("d e [2]:[77]")
    )
    with pytest.raises(ParseError, match="before any network") as exc:
        ShowBgpAllDampeningFlapStatisticsParser.parse(output)
    assert isinstance(exc.value.__cause__, ValueError)
