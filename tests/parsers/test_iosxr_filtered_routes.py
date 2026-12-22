"""Check path associations in IOS-XR filtered route tables."""

from pathlib import Path

from muninn import Muninn

_XR = Path(__file__).parent / "cisco_iosxr"


def test_static_path_order(runtime: Muninn) -> None:
    """Two links to the same address remain separate and in printed order."""
    raw = (_XR / "show_route_vrf_ipv4_static/002_xrd/input.txt").read_text()
    text = raw + "    [15/0] via 10.20.0.2 (nexthop in vrf RED), 00:00:15, Gi0/0/0/0\n"
    routes = runtime.parse("ios-xr", "show route vrf BLUE ipv4 static", text)
    assert routes["203.0.113.0/24"]["next_hops"] == [
        {"next_hop": "10.20.0.2", "interface": "GigabitEthernet0/0/0/1"},
        {"next_hop": "10.20.0.2", "interface": "GigabitEthernet0/0/0/0", "vrf": "RED"},
    ]


def test_bgp_path_attributes(runtime: Muninn) -> None:
    """Keep each metric and omit an unprinted lookup VRF."""
    raw = (_XR / "show_route_vrf_all_ipv4_bgp/001_xrd/input.txt").read_text()
    text = raw.replace(
        "VRF: BLUE", "    [200/7] via 10.255.0.2, 00:00:20, Gi0/0/0/1\nVRF: BLUE"
    )
    routes = runtime.parse("ios-xr", "show route vrf all ipv4 bgp", text)
    assert routes["RED"]["10.2.2.0/24"]["next_hops"] == [
        {"next_hop": "10.255.0.2", "vrf": "default", "distance": 200, "metric": 0},
        {
            "next_hop": "10.255.0.2",
            "interface": "GigabitEthernet0/0/0/1",
            "distance": 200,
            "metric": 7,
        },
    ]
