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


def test_shifted_aggregates_and_extra_paths() -> None:
    """Genie ShowBgpVrfAllAll/cli/equal has shifted addresses and tab stops."""
    output = (_HERE / "_nxos_bgp/golden_output_1_output.txt").read_text()
    vrfs = ShowIpBgpParser.parse(output)["vrfs"]
    local = vrfs["VRF1"]["address_families"]
    vpn = vrfs["default"]["address_families"]
    v4 = local["IPv4 Unicast"]["routes"]
    v6 = local["IPv6 Unicast"]["routes"]
    vpn4 = vpn["VPNv4 Unicast"]["route_distinguishers"]["100:100"]["routes"]
    vpn6 = vpn["VPNv6 Unicast"]["route_distinguishers"]["100:100"]["routes"]
    for routes, prefix, hop in (
        (v4, "10.121.0.0/8", "0.0.0.0"),
        (vpn4, "10.121.0.0/8", "0.0.0.0"),
        (v6, "2001:db8:400::/8", "0::"),
        (vpn6, "2001:db8:400::/8", "0::"),
    ):
        assert routes[prefix]["paths"][0] == {
            "status_codes": "*>",
            "path_type": "a",
            "next_hop": hop,
            "locprf": 100,
            "weight": 32768,
            "origin": "i",
        }
    assert v4["10.121.0.0/8"]["paths"][1:] == [
        {"next_hop": hop, "metric": 0, "locprf": 100, "weight": 32768, "origin": "e"}
        for hop in ("10.64.4.4", "10.144.6.6")
    ]
    for routes, prefix, hop in (
        (v4, "10.21.33.33/32", "10.36.3.3"),
        (vpn4, "10.21.33.33/32", "10.36.3.3"),
        (v6, "2001::33/128", "::ffff:10.36.3.3"),
        (vpn6, "2001::33/128", "::ffff:10.36.3.3"),
    ):
        assert routes[prefix]["paths"] == [
            {
                "status_codes": "*>",
                "path_type": "i",
                "next_hop": hop,
                "metric": 0,
                "locprf": 100,
                "weight": 0,
                "origin": "?",
            }
        ]


def test_shifted_ipv6_next_hops() -> None:
    """Genie ShowBgpVrfAllAll/cli/equal shifts all three numeric columns."""
    output = (_HERE / "_nxos_bgp/golden_output_3_output.txt").read_text()
    families = ShowIpBgpParser.parse(output)["vrfs"]["default"]["address_families"]
    for name in ("IPv4 Unicast", "IPv4 Label Unicast"):
        routes = families[name]["routes"]
        for prefix in ("10.16.0.0/8", "10.106.0.0/8", "192.168.51.0/8"):
            assert routes[prefix]["paths"][0] == {
                "status_codes": "*",
                "path_type": "i",
                "next_hop": "2001:db8:8b05::112",
                "metric": 0,
                "locprf": 100,
                "weight": 0,
                "origin": "?",
            }


def test_evpn_row_checks() -> None:
    """Reject an orphaned EVPN route and an unreadable wrapped path."""
    capture = _HERE / "nxos/show_bgp_vrf_all_all/002_evpn/input.txt"
    output = capture.read_text()
    with pytest.raises(ParseError, match="before VRF heading"):
        ShowIpBgpParser.parse(output.splitlines(keepends=True)[-2])
    with pytest.raises(ParseError, match="Unreadable BGP route"):
        ShowIpBgpParser.parse(output.replace("32768", "xxxxx", 1))
