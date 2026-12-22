"""Check missing sections and columns using IOS-XR capture variations."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "parsers/cisco_iosxr" / command
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Share the parser registry across capture variations."""
    return Muninn()


def test_missing_packet_symbols(runtime: Muninn) -> None:
    """Keep the ping summary when individual outcomes are missing."""
    text = _capture("ping").replace("!!!!!", "")
    result = runtime.parse("ios-xr", "ping", text)
    assert "packet_data" not in result
    assert result["packets_received"] == 5


def test_missing_offload_line(runtime: Muninn) -> None:
    """A missing hardware row gives no offload status."""
    lines = _capture("show_bfd_sessions").splitlines()
    sessions = runtime.parse("ios-xr", "show bfd sessions", "\n".join(lines[:-1]))
    session = sessions["FortyGigabitEthernet0/2/1/1"]["10.100.100.129"]
    assert "interface" not in session
    assert "hardware_offload" not in session
    assert (
        sessions["FortyGigabitEthernet0/0/1/0"]["10.100.100.141"]["hardware_offload"]
        is False
    )


def test_missing_family_sections(runtime: Muninn) -> None:
    """Omit address families when no section is reported."""
    text = _capture("show_bgp_all_all_process").partition("Address family:")[0]
    assert "address_families" not in runtime.parse(
        "ios-xr", "show bgp all all process", text
    )
    text = _capture("show_bgp_neighbors").replace("For Address Family:", "")
    peers = runtime.parse("ios-xr", "show bgp neighbors", text)
    assert all("address_families" not in peer for peer in peers.values())


def test_nexthop_sections(runtime: Muninn) -> None:
    """A count alone does not describe processing or list next hops."""
    text = _capture("show_bgp_all_all_nexthops")
    header = text.partition("Total Nexthop Processing")[0]
    fields = text[text.index("Gateway Address Family:") : text.index("Next Hop ")]
    result = runtime.parse("ios-xr", "show bgp all all nexthops", header + fields)
    family = result["address_families"]["VPNv4 Unicast"]
    assert "processing" not in family
    assert "nexthops" not in family
    assert family["nexthop_count"] == 2


def test_instance_neighbor_heading(runtime: Muninn) -> None:
    """Distinguish an absent neighbor table from a header without rows."""
    text = _capture("show_bgp_instance_all_summary")
    before, heading, after = text.partition("Neighbor ")

    def vrf(output: str) -> dict:
        result = runtime.parse("ios-xr", "show bgp instance all summary", output)
        return result["instances"]["default"]["address_families"]["IPv4 Unicast"][
            "vrfs"
        ]["default"]

    assert "neighbors" not in vrf(before)
    assert vrf(before + heading + after.splitlines()[0])["neighbors"] == {}


@pytest.mark.parametrize(
    ("command", "columns"),
    [
        ("show bgp l2vpn evpn", "0 i"),
        ("show bgp vrf CUSTOMER_A", "0     50      0 ?"),
    ],
)
def test_missing_route_weight(runtime: Muninn, command: str, columns: str) -> None:
    """Retain the origin when the weight column is absent."""
    folder = "show_bgp_vrf" if "vrf" in command else "show_bgp_l2vpn_evpn"
    text = _capture(folder).replace(columns, columns[-1], 1)
    header = text.partition("Network ")[0]
    assert "route_distinguishers" not in runtime.parse("ios-xr", command, header)
    result = runtime.parse("ios-xr", command, text)
    route = next(iter(result["route_distinguishers"].values()))["routes"][0]
    assert "weight" not in route
    assert "origin" in route

    without_origin = _capture(folder).replace(columns, "0", 1)
    result = runtime.parse("ios-xr", command, without_origin)
    route = next(iter(result["route_distinguishers"].values()))["routes"][0]
    assert route["weight"] == 0
    assert "origin" not in route


def test_origin_without_as_path(runtime: Muninn) -> None:
    """A standalone origin does not supply an AS path."""
    text = _capture("show_bgp_vrf_all_neighbors_advertised_routes").replace(
        "3222 65401i", "i", 1
    )
    result = runtime.parse(
        "ios-xr", "show bgp vrf all neighbors 10.244.28.102 advertised-routes", text
    )
    route = result["vrfs"]["VRF_NAME:9196"]["prefixes"]["0.0.0.0/0"]
    assert "as_path" not in route
    assert route["origin"] == "IGP"


def test_route_without_descriptors(runtime: Muninn) -> None:
    """Report paths only when the descriptor section appears."""
    text = _capture("show_route_ipv4_prefix_connected").partition(
        "Routing Descriptor Blocks"
    )[0]
    result = runtime.parse("ios-xr", "show route ipv4 10.23.90.0/24", text)
    assert "paths" not in result["routes"]["10.23.90.0/24"]


def test_process_flags_without_values(runtime: Muninn) -> None:
    """An empty flag value cannot establish a disabled state."""
    text = _capture("show_bgp_all_all_process").replace(
        "Graceful restart enabled", "Graceful restart "
    )
    text = text.replace("Dynamic MED is Disabled", "Dynamic MED is -")
    result = runtime.parse("ios-xr", "show bgp all all process", text)
    assert "graceful_restart" not in result
    family = result["address_families"]["VPNv4 Unicast"]
    assert "dynamic_med" not in family
    assert family["dampening"] is False


def test_disabled_offload(runtime: Muninn) -> None:
    """An explicit disabled state still reports false."""
    text = _capture("show_bfd_sessions").replace("No    n/a", "Disabled    n/a", 1)
    sessions = runtime.parse("ios-xr", "show bfd sessions", text)
    assert (
        sessions["FortyGigabitEthernet0/0/1/0"]["10.100.100.141"]["hardware_offload"]
        is False
    )


@pytest.mark.parametrize(
    ("command", "capture", "name"),
    [
        (
            "show bgp nexthops 10.4.16.16",
            "show_bgp_nexthops_10.4.16.16",
            "VRF: default",
        ),
        (
            "show bgp vrf all neighbors 10.0.0.1 advertised-routes",
            "show_bgp_vrf_all_neighbors_advertised_routes",
            "(default for vrf VRF_NAME:9196)",
        ),
        (
            "show dhcp ipv4 proxy binding",
            "show_dhcp_ipv4_proxy_binding",
            "DHCP-VRF",
        ),
        (
            "show dhcp ipv4 proxy binding interface GigabitEthernet 0/0/0/0.2002",
            "show_dhcp_ipv4_proxy_binding_interface",
            "DHCP-VRF",
        ),
    ],
)
def test_missing_vrf(runtime: Muninn, command: str, capture: str, name: str) -> None:
    """Reject data without its printed VRF identifier."""
    raw = _capture(capture)
    with pytest.raises(ParseError, match="Missing VRF"):
        runtime.parse("cisco_iosxr", command, raw.replace(name, ""))


def test_advertised_routes_heading_only(runtime: Muninn) -> None:
    """An empty table has no VRF entry to name."""
    raw = _capture("show_bgp_vrf_all_neighbors_advertised_routes")
    heading = raw.partition("Route Distinguisher:")[0]
    assert runtime.parse(
        "cisco_iosxr", "show bgp vrf all neighbors 10.0.0.1 advertised-routes", heading
    ) == {"vrfs": {}}
