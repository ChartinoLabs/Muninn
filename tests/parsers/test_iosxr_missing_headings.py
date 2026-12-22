"""Check IOS-XR session and neighbor rows with missing grouping information."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.parsers.cisco_iosxr.show_macsec_mka_summary import (
    ShowMacsecMkaSummaryParser,
)
from muninn.parsers.cisco_iosxr.show_ospf_neighbor import ShowOspfNeighborParser

_XR = Path(__file__).parent / "cisco_iosxr"


def test_macsec_session_before_node_heading() -> None:
    """Reject sessions without a node location."""
    raw = (_XR / "show_macsec_mka_summary/001_basic/input.txt").read_text()
    with pytest.raises(ParseError, match="Missing node heading") as exc:
        ShowMacsecMkaSummaryParser.parse(raw.replace("NODE: node0_0_CPU0", ""))
    assert isinstance(exc.value.__cause__, ValueError)


def test_ospf_heading_without_process_id() -> None:
    """Reject an incomplete OSPF heading."""
    raw = (_XR / "show_ospf_neighbor/002_single_neighbor_init/input.txt").read_text()
    with pytest.raises(ParseError, match="Missing process ID") as exc:
        ShowOspfNeighborParser.parse(
            raw.replace("Neighbors for OSPF 500", "Neighbors for OSPF")
        )
    assert isinstance(exc.value.__cause__, ValueError)
