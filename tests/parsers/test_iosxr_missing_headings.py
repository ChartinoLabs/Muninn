"""Check IOS-XR session and neighbor rows with missing grouping information."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.parsers.cisco_iosxr.show_macsec_mka_summary import (
    ShowMacsecMkaSummaryParser,
)
from muninn.parsers.cisco_iosxr.show_ospf_neighbor import ShowOspfNeighborParser
from muninn.parsers.cisco_iosxr.show_pim_ipv4_interface import (
    ShowPimIpv4InterfaceParser,
)
from muninn.parsers.cisco_iosxr.show_pim_ipv4_neighbor import ShowPimIpv4NeighborParser
from muninn.parsers.cisco_iosxr.show_ssh_history import ShowSshHistoryParser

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


def test_pim_interface_before_vrf() -> None:
    """Reject interfaces without a VRF heading."""
    raw = (_XR / "show_pim_ipv4_interface/001_basic/input.txt").read_text()
    with pytest.raises(ParseError, match="before VRF heading") as exc:
        ShowPimIpv4InterfaceParser.parse(
            raw.replace("PIM interfaces in VRF default", "")
        )
    assert isinstance(exc.value.__cause__, ValueError)


def test_pim_neighbor_before_vrf() -> None:
    """Reject neighbors without a VRF heading."""
    raw = (_XR / "show_pim_ipv4_neighbor/001_basic/input.txt").read_text()
    with pytest.raises(ParseError, match="before VRF heading") as exc:
        ShowPimIpv4NeighborParser.parse(raw.replace("PIM neighbors in VRF default", ""))
    assert isinstance(exc.value.__cause__, ValueError)


def test_ssh_history_before_direction() -> None:
    """Reject channels without a direction heading."""
    raw = (_XR / "show_ssh_history/001_incoming/input.txt").read_text()
    with pytest.raises(ParseError, match="before direction heading") as exc:
        ShowSshHistoryParser.parse(raw.replace("Incoming sessions", ""))
    assert isinstance(exc.value.__cause__, ValueError)
