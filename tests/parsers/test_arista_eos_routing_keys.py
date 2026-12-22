"""Check EOS routing entries that lack a unique key or a VRF heading."""

from pathlib import Path

import pytest

from muninn import ParseError
from muninn.parsers.arista_eos.show_ip_bgp_detail import ShowIpBgpDetailParser
from muninn.parsers.arista_eos.show_pim_ipv4_neighbor import ShowPimIpv4NeighborParser

_CAPTURES = Path(__file__).parent / "arista_eos"


def test_pim_neighbor_before_vrf_heading() -> None:
    """A neighbor cannot be assigned to a VRF before its heading."""
    capture = _CAPTURES / "show_pim_ipv4_neighbor/001_basic/input.txt"
    output = capture.read_text().removeprefix("PIM Neighbor Table for default VRF\n")

    with pytest.raises(ParseError, match="PIM neighbor row before VRF heading") as exc:
        ShowPimIpv4NeighborParser.parse(output)
    assert isinstance(exc.value.__cause__, ValueError)


def test_repeated_bgp_next_hop_and_rx_path_id() -> None:
    """Keep both peers in order even when the next hop and path ID repeat."""
    capture = _CAPTURES / "show_ip_bgp_detail/001_basic/input.txt"
    output = capture.read_text().replace("10.10.25.2 from", "10.10.23.2 from")
    output = output.replace(
        "      Rx SAFI:", "      Rx path id: 0x1\n      Rx SAFI:", 2
    )

    vrf = ShowIpBgpDetailParser.parse(output)["vrfs"]["default"]
    paths = vrf["prefixes"]["10.103.1.0/24"]["paths"]
    assert [(p["next_hop"], p["rx_path_id"], p["peer"]) for p in paths] == [
        ("10.10.23.2", "0x1", "10.10.23.2"),
        ("10.10.23.2", "0x1", "10.10.25.2"),
    ]
