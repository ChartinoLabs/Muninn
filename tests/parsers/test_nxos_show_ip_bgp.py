"""Check unreadable NX-OS BGP tables and genuinely empty ones."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.parsers.nxos.show_ip_bgp import ShowIpBgpParser

_HERE = Path(__file__).parent
_BASIC = _HERE / "nxos/show_ip_bgp/001_basic_routes/input.txt"


@pytest.mark.parametrize(
    ("filename", "message"),
    [
        ("cisco_nxos_show_ip_bgp.raw", "before VRF heading"),
        ("cisco_nxos_show_ip_bgp1.raw", "Unreadable BGP route"),
    ],
)
def test_unreadable_routes(filename: str, message: str) -> None:
    """Use the raw ntc-templates tests/cisco_nxos/show_ip_bgp captures."""
    output = (_HERE / "_nxos_bgp" / filename).read_text()
    with pytest.raises(ParseError, match=message) as exc:
        ShowIpBgpParser.parse(output)
    assert isinstance(exc.value.__cause__, ValueError)


def test_missing_vrf_heading_with_table_version() -> None:
    """An otherwise complete table cannot supply its own VRF."""
    output = _BASIC.read_text().split("\n", 1)[1]
    with pytest.raises(ParseError, match="before VRF heading"):
        ShowIpBgpParser.parse(output)


@pytest.mark.parametrize(
    ("original", "replacement"), [("32768 ?", "xxxxx ?"), ("*>r", "*>z")]
)
def test_bad_row_after_valid_routes(original: str, replacement: str) -> None:
    """An unreadable last path must not produce a partial table."""
    output = _BASIC.read_text().replace(original, replacement)
    with pytest.raises(ParseError, match="Unreadable BGP route"):
        ShowIpBgpParser.parse(output)


def test_incomplete_wrapped_route() -> None:
    """A wrapped network still needs a path on the following line."""
    capture = _HERE / "nxos/show_ip_bgp/004_ipv6_wrapped_networks/input.txt"
    output = capture.read_text().split("  0::", 1)[0]
    with pytest.raises(ParseError, match="without path"):
        ShowIpBgpParser.parse(output)


def test_empty_table() -> None:
    """The column heading alone does not count as a route."""
    output = _BASIC.read_text().split("*>l", 1)[0]
    vrf = ShowIpBgpParser.parse(output)["vrfs"]["default"]
    assert vrf["address_families"]["IPv4 Unicast"] == {
        "table_version": 100,
        "router_id": "10.10.0.1",
    }
