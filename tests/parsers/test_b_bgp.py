"""IOS and IOS-XE BGP command forms and capture variations."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_IPV4 = "show_bgp_all_detail/003_link_local"
_TEMPLATES = "show_ip_bgp_l2vpn_evpn_neighbors_10.37.176.11/001_templates"
_BLUE = "show_ip_bgp_vpnv4_vrf_blue_10.144.0.0/001_additional"
_VPN = "show_bgp_vpnv4_unicast_rd_5918-51_summary/001_peer"
_VPLS = "show_bgp_l2vpn_vpls_all_neighbors_192.168.165.120/001_diverse_paths"
_VXLAN = "show_bgp_vpnv4_unicast_vrf_green_1-1-192.1.0.40-24/001_vxlan"


@pytest.mark.parametrize(
    ("systems", "command", "case"),
    [
        ("iosxe", "show bgp ipv6", "show_bgp_ipv6_unicast/004_wrapped"),
        (
            "iosxe",
            "show ip bgp l2vpn evpn all summary",
            "show_bgp_l2vpn_evpn_all_summary/001_dotted_as",
        ),
        ("ios iosxe", "show bgp vpnv4 unicast vrf L3VPN-0051 summary", _VPN),
        ("ios iosxe", "show bgp vpnv4 unicast rd 1.100:2 summary", _VPN),
        ("ios iosxe", "show bgp l2vpn vpls all neighbors 192.168.165.119", _VPLS),
        (
            "ios iosxe",
            "show ip bgp l2vpn evpn neighbors 10.22.55.96",
            _TEMPLATES,
        ),
        (
            "ios iosxe",
            "show ip bgp link-state link-state neighbors",
            "show_ip_bgp_link-state_link-state_neighbors/001_idle",
        ),
        (
            "ios iosxe",
            "show ip bgp vpnv4 rd 192.0.2.1:5 neighbors 192.0.2.2 advertised-routes",
            "show_ip_bgp_vpnv4_rd_65000-100_neighbors_172.16.1.1_advertised-routes/001_local",
        ),
        (
            "iosxe",
            "show ip bgp vpnv4 vrf blue 10.0.0.0",
            _BLUE,
        ),
    ],
)
def test_command_forms(runtime: Muninn, systems: str, command: str, case: str) -> None:
    """Reuse one fixture per layout and take values from the output."""
    output = (_ROOT / case / "input.txt").read_text()
    expected = json.loads((_ROOT / case / "expected.json").read_text())
    for system in systems.split():
        assert runtime.parse(system, command, output) == expected


@pytest.mark.parametrize(
    "word",
    ["all", "summary", "detail", "vrf", "interface", "ipv4", "unicast", "routes"],
)
def test_vrf_keyword(runtime: Muninn, word: str) -> None:
    """A command keyword cannot stand for the VRF name."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", f"show bgp vrf {word} 10.0.0.1")


def test_vpn_down_peer(runtime: Muninn) -> None:
    """The state replaces the prefix count for a down peer."""
    output = (
        (_ROOT / _VPN / "input.txt")
        .read_text()
        .replace("05:07:45      100", "never      Idle (Admin)")
    )
    result = runtime.parse("iosxe", "show bgp vpnv4 unicast vrf red summary", output)
    family = result["address_families"]["IPv4 Unicast"]
    assert family["neighbors"]["192.168.10.253"]["state_pfxrcd"] == "Idle (Admin)"


@pytest.mark.parametrize("row", ["Egress VNI broken", "Encap 8"])
def test_bad_vxlan_row(runtime: Muninn, row: str) -> None:
    """Reject unreadable and repeated remote attributes."""
    output = (_ROOT / _VXLAN / "input.txt").read_text()
    with pytest.raises(ParseError, match=row):
        runtime.parse(
            "iosxe",
            "show bgp vpnv4 unicast vrf red 65001:2:192.0.2.1/32",
            output.replace("Egress VNI 50901", row),
        )


@pytest.mark.parametrize(
    "command",
    [
        "show bgp l2vpn vpls all neighbors bad",
        "show ip bgp l2vpn evpn neighbors dead",
        "show ip bgp vpnv4 all neighbors cafe received-routes",
    ],
)
def test_neighbor_address(runtime: Muninn, command: str) -> None:
    """A hexadecimal word alone is not a peer address."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", command)


def test_ipv4_optional_fields(runtime: Muninn) -> None:
    """Keep both paths when the epoch is absent or has a placeholder."""
    output = (_ROOT / _IPV4 / "input.txt").read_text()
    output = output.replace("Refresh Epoch 1", "").replace(
        "Refresh Epoch 2", "Refresh Epoch -"
    )
    output = output.replace("metric 0", "metric N/A").replace(
        "tx pathid: 0x0", "tx pathid: -"
    )
    output = output.replace("Flag: 0x100", "Flag: --").replace(
        "2 available", "- available"
    )
    output = output.replace("valid, external", "pending, external")
    result = runtime.parse("iosxe", "show bgp all detail", f"R1>{output}\nR1>")
    route = result["address_families"]["IPv4 Unicast"]["routes"]["10.84.1.1/32"]
    assert "paths_available" not in route and "flag" not in route
    first, second = route["paths"]
    assert first["as_path"] == "64512.64201 64512.64201 64512"
    assert first["origin_flags"] == ["pending"]
    assert "refresh_epoch" not in first and "refresh_epoch" not in second
    assert "tx_pathid" not in second and "metric" not in second
    assert second["localpref"] == 100


@pytest.mark.parametrize(
    "row", ["garbage", "Flag: duplicate", "tx pathid: 0x0 garbage"]
)
def test_invalid_ipv4_detail(runtime: Muninn, row: str) -> None:
    """Reject malformed or duplicate data in the unheaded table."""
    output = (_ROOT / _IPV4 / "input.txt").read_text()
    if row.startswith("tx"):
        output = output.replace("tx pathid: 0x0", row)
    else:
        output = output.replace("Flag: 0x100", f"Flag: 0x100\n{row}")
    with pytest.raises(ParseError, match=row):
        runtime.parse("iosxe", "show bgp all detail", output)


def test_duplicate_ipv4_prefix(runtime: Muninn) -> None:
    """A second prefix must not overwrite the first entry."""
    output = (_ROOT / _IPV4 / "input.txt").read_text()
    with pytest.raises(ParseError, match="10.84.1.1/32"):
        runtime.parse(
            "iosxe", "show bgp all detail", output + output.partition("\n")[2]
        )


def test_attached_internal_path(runtime: Muninn) -> None:
    """Keep a multipath marker separate from the internal path type."""
    case = "show_ip_bgp_vpnv4_rd_65109-10000/001_internal"
    output = (_ROOT / case / "input.txt").read_text().replace("*>i", "*mi")
    result = runtime.parse("iosxe", "show ip bgp vpnv4 rd 65109:10000", output)
    routes = result["route_distinguishers"]["65109:10000"]["routes"]
    first, second = routes["10.229.11.11/32"]["paths"]
    assert first["status_codes"] == "*m" and second["status_codes"] == "*"
    assert first["path_type"] == "i" and first["locprf"] == 100


def test_recursive_path(runtime: Muninn) -> None:
    """A missing metric after a numeric AS must not turn it into an update group."""
    output = (_ROOT / _BLUE / "input.txt").read_text()
    output = output.replace(" , recursive", ", recursive").replace(
        "metric 21", "metric --"
    )
    output = output.replace("1, imported path from 12:23:10.144.0.0/24", "1", 1)
    result = runtime.parse("iosxe", "show ip bgp vpnv4 vrf blue 10.144.0.0", output)
    route = result["route_distinguishers"]["10:12"]["routes"]["10.144.0.0/24"]
    assert route["advertised_to_update_groups"] == [6]
    first = route["paths"][0]
    assert first["as_path"] == "1" and "next_hop_metric" not in first
    assert first["cluster_list"] == "10.0.0.1" and first["recursive_via"] == "host"


def test_wrapped_templates(runtime: Muninn) -> None:
    """Keep wrapped session and policy names in their respective sections."""
    output = (_ROOT / _TEMPLATES / "input.txt").read_text()
    output = output.replace("BGP-OVERLAY-PEER-", "BGP-OVERLAY-PEER-\n")
    output = output.replace("peer is Down", "peer is --").replace(
        "multi-hop) with", "-) with"
    )
    result = runtime.parse(
        "iosxe", "show ip bgp l2vpn evpn neighbors 10.37.176.11", output
    )
    peer = result["neighbors"]["10.37.176.11"]
    assert "bfd_state" not in peer and "bfd_fast_fallover" not in peer
    assert peer["bfd_c_bit"] == "check-control-plane-failure"
    assert peer["session_template"] == "BGP-OVERLAY-PEER-SESSION-4200006053"
    family = peer["address_families"]["L2VPN E-VPN"]
    assert family["policy_template"] == "BGP-OVERLAY-PEER-POLICY-4200006053"


def test_vxlan_missing_via(runtime: Muninn) -> None:
    """Keep forwarding information when the next-hop table is unreported."""
    output = (_ROOT / _VXLAN / "input.txt").read_text().replace("via default", "via --")
    result = runtime.parse(
        "iosxe", "show bgp vpnv4 unicast vrf green 1:1:192.1.0.40/24", output
    )
    route = result["route_distinguishers"]["1:1"]["routes"]["192.1.0.40/32"]
    path = route["paths"][0]
    assert "via" not in path and path["remote_vxlan"]["egress_vni"] == 50901


def test_invalid_vpls_block(runtime: Muninn) -> None:
    """A malformed RD must not become a VPLS route key."""
    case = "show_ip_bgp_l2vpn_vpls_all/001_ve_blocks"
    output = (_ROOT / case / "input.txt").read_text()
    with pytest.raises(ParseError, match="VEID-2"):
        runtime.parse(
            "iosxe",
            "show ip bgp l2vpn vpls all",
            output.replace("100:1051:VEID", "1..2:1051:VEID"),
        )
