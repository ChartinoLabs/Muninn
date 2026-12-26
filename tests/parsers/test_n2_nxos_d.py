"""NX-OS variants and edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).with_name("nxos") / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "variant"),
    [
        ("show ipv6 rip vrf all", "show ipv6 rip"),
        ("show ipv6 rip route vrf all", "show ipv6 rip route"),
        ("show ipv6 route summary", "show ipv6 route summary vrf all"),
        ("show routing bgp", "show routing"),
        ("show vdc resource detail", "show vdc resource vlan detail"),
        ("show virtual-service core", "show virtual-service core name guestshell+"),
        (
            "show fabric multicast ipv4 mroute vrf all",
            "show fabric multicast ipv4 mroute",
        ),
        (
            "show fabric multicast ipv4 sa-ad-route",
            "show fabric multicast ipv4 sa-ad-route vrf all",
        ),
    ],
)
def test_variants(runtime: Muninn, command: str, variant: str) -> None:
    """Command arguments select the same layout and do not consume pipes."""
    raw = _capture(command)
    assert runtime.parse("nxos", command, raw) == runtime.parse("nxos", variant, raw)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", variant + " | include foo", raw)


@pytest.mark.parametrize(
    "command",
    [
        "show routing bgp",
        "show virtual-service detail",
        "show service-acceleration high-availability status",
        "show ipv6 rip route vrf all",
        "show ipv6 route summary",
        "show track list boolean brief",
        "show consistency-checker service-acceleration vlan 2001-2031",
        "show service-acceleration status details",
        "show vdc resource detail",
        "show virtual-service list",
        "show virtual-service utilization name guestshell+",
        "show fabric multicast ipv4 mroute vrf all",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Include the unreadable row in the error."""
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("nxos", command, _capture(command) + "\ndamaged row")


def test_down_peer(runtime: Muninn) -> None:
    """Keep new HA states and omit an absent reason."""
    command = "show service-acceleration high-availability status"
    raw = (
        _capture(command)
        .replace("ha-unavailable", "down")
        .replace("local service failure", "-")
    )
    peer = runtime.parse("nxos", command, raw)["peers"]["198.18.0.20"]
    assert peer == {"peer_service_state": "ready", "ha_state_with_peer": "down"}


def test_duplicate_resource(runtime: Muninn) -> None:
    """Reject a repeated VDC name under a single resource."""
    command = "show vdc resource detail"
    raw = _capture(command)
    with pytest.raises(ParseError, match="example.cisco.com"):
        runtime.parse("nxos", command, raw + "\n" + raw.strip().splitlines()[-1])


def test_released_track_brief(runtime: Muninn) -> None:
    """Legacy rows allow single spaces, repeated IDs, and unrelated text."""
    command = "show track brief"
    raw = _capture(command)
    row = " ".join(raw.splitlines()[-1].split())
    result = runtime.parse("nxos", command, raw + "\nextra text\n" + row)
    assert result == runtime.parse("nxos", command, raw)


def test_sparse_track(runtime: Muninn) -> None:
    """A blank instance and last change leave the list parameter intact."""
    command = "show track list boolean brief"
    raw = _capture(command).replace("-----", "     ").replace("never", "")
    assert runtime.parse("nxos", command, raw)["track"]["9"] == {
        "tracktype": "List",
        "parameter": "Boolean and",
        "state": "DOWN",
    }


def test_sparse_peer(runtime: Muninn) -> None:
    """A reason can follow a blank HA state."""
    command = "show service-acceleration high-availability status"
    raw = (
        _capture(command)
        .replace("ha-unavailable", " " * 14)
        .replace("198.18.0.19", "-")
    )
    result = runtime.parse("nxos", command, raw)
    assert "ha_source_address" not in result
    assert result["peers"]["198.18.0.20"] == {
        "peer_service_state": "ready",
        "reason": "local service failure",
    }


def test_sparse_affinity(runtime: Muninn) -> None:
    """Keep the DPU and state separate for wrapped and sparse VRFs."""
    command = "show service-acceleration status details"
    name = "tenant-" + "x" * 28
    raw = (
        _capture(command)
        .replace("198.18.0.15", "N/A")
        .replace("vxlan-1001", name + "\n" + " " * 16)
        .replace("forwarding ready", " " * 16, 1)
        .replace("forwarding ready        1-2", "idle", 1)
    )
    result = runtime.parse("nxos", command, raw)
    assert "source_address" not in result
    assert result["vrfs"][name] == {"affinity_dpu": "1-2"}
    assert result["vrfs"]["vxlan-1002"] == {"operational_state": "idle"}


def test_sparse_vdc(runtime: Muninn) -> None:
    """A wrapped VDC name and blank Max do not shift Used."""
    command = "show vdc resource detail"
    raw = (
        _capture(command)
        .replace("example.cisco.com", "a" * 35 + "\n" + " " * 19, 1)
        .replace("4094      422", "          422", 1)
    )
    resources = runtime.parse("nxos", command, raw)["resources"]
    assert resources["vlan"]["vdcs"]["a" * 35] == {
        "min": 16,
        "used": 422,
        "unused": 0,
        "avail": 3672,
    }


def test_sparse_limits(runtime: Muninn) -> None:
    """Keep available capacity when the committed amount is blank."""
    command = "show virtual-service global"
    raw = _capture(command).replace("20            1", "20             ")
    limits = runtime.parse("nxos", command, raw)["resource_virtualization_limits"]
    assert limits["system CPU (%)"] == {"quota": 20, "available": 19}


def test_sparse_services(runtime: Muninn) -> None:
    """Handle a full-width name, missing status, and missing package."""
    command = "show virtual-service list"
    raw = (
        _capture(command)
        .replace("guestshell.ova", "")
        .replace("lxc4                    ", "x" * 24)
        .replace("Installed          ft", "                   ft")
    )
    services = runtime.parse("nxos", command, raw)["virtual_services"]
    assert services["guestshell+"] == {"status": "Activated"}
    assert services["x" * 24] == {"status": "Not Installed"}
    assert services["sc_sanity_03"] == {"package_name": "ft_mv_no_onep.ova"}


def test_wrapped_core(runtime: Muninn) -> None:
    """Keep the PID under the complete service name."""
    command = "show virtual-service core"
    raw = _capture(command).replace("guestshell+", "s" * 22 + "\n" + " " * 11)
    services = runtime.parse("nxos", command, raw)["virtual_services"]
    assert services["s" * 22]["sleep"]["266"] == "2019-05-30 19:53:28"


def test_sparse_sids(runtime: Muninn) -> None:
    """Keep the range when Type and SRGB are absent and identify bad rows."""
    command = "show segment-routing mpls ipv4 connected-prefix-sid-map"
    raw = _capture(command).replace("Indx 1     Y", "     1", 1)
    tables = runtime.parse("nxos", command, raw)["vrfs"]["default"]["tables"]
    assert tables["base"]["13.11.2.0/24"] == {"sid": 713, "range": 1}
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse(
            "nxos", command, raw.replace("node01#\n", "damaged row\nnode01#\n")
        )


def test_route_markers(runtime: Muninn) -> None:
    """Distinguish the two best markers and handle dotted AS and missing counts."""
    command = "show routing bgp"
    raw = (
        _capture(command)
        .replace("*via", "**via")
        .replace("1/0", "-/1")
        .replace("bgp-1", "bgp-1.101")
        .replace("200/2219", "200/N/A")
    )
    route = runtime.parse("nxos", command, raw)["vrfs"]["VRF_Flow1_1"]["routes"][
        "100:1:1::1/128"
    ]
    path = route["next_hops"][0]
    assert "ubest" not in route and "metric" not in path
    assert path["best_mcast"] and "best" not in path and path["process"] == "1.101"
    with pytest.raises(ParseError):
        runtime.parse("nxos", command, "\n".join(raw.strip().splitlines()[1:]))


def test_sparse_route_summary(runtime: Muninn) -> None:
    """Omit placeholders in totals and mask counts."""
    command = "show ipv6 route summary"
    raw = (
        _capture(command)
        .replace("routes: 17", "routes: -")
        .replace("paths:  0", "paths:  N/A")
        .replace("/10: 1", "/10: -")
    )
    vrf = runtime.parse("nxos", command, raw)["vrfs"]["default"]
    assert "total_routes" not in vrf and "total_multicast_paths" not in vrf
    assert "/10" not in vrf["routes_per_mask_length"]


@pytest.mark.parametrize(
    "command",
    [
        "show fabric multicast ipv4 mroute vrf all",
        "show fabric multicast ipv4 sa-ad-route",
    ],
)
def test_missing_vni(runtime: Muninn, command: str) -> None:
    """A placeholder VNI leaves the printed database intact."""
    raw = _capture(command).replace("VNI: 0", "VNI: --")
    assert runtime.parse("nxos", command, raw)["vrfs"]["default"] == {"routes": {}}


def test_redirect_count_placeholder(runtime: Muninn) -> None:
    """Preserve the interface when the redirect count is unavailable."""
    command = "show consistency-checker service-acceleration vrf vxlan-1001"
    raw = _capture(command).replace("Vlan11 has 2", "Vlan11 has --", 1)
    sections = runtime.parse("nxos", command, raw)["vrfs"]["vxlan-1001"]["sections"]
    check = sections["SAS REDIRECT CONSISTENCY"][3]
    assert check["interface"] == "Vlan11" and "redirect_rules" not in check


def test_attachment_alignment(runtime: Muninn) -> None:
    """Reject arbitrary text with as many tokens as an attachment row."""
    command = "show virtual-service detail"
    raw = _capture(command).replace("Watchdog", "bad data here")
    with pytest.raises(ParseError, match="bad data here"):
        runtime.parse("nxos", command, raw)


def test_vxlan_preamble(runtime: Muninn) -> None:
    """The released VXLAN parser still finds the heading after a preamble."""
    raw = _capture("show vxlan")
    assert runtime.parse("nxos", "show vxlan", "extra text\n" + raw) == runtime.parse(
        "nxos", "show vxlan", raw
    )


@pytest.mark.parametrize(
    ("command", "invalid"),
    [
        (
            "show service-acceleration status details",
            "show service-acceleration status bogus",
        ),
        (
            "show consistency-checker service-acceleration vlan 2001-2031",
            "show consistency-checker service-acceleration vlan --",
        ),
    ],
)
def test_invalid_arguments(runtime: Muninn, command: str, invalid: str) -> None:
    """Reject unsupported keywords and malformed VLAN ranges."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", invalid, _capture(command).replace(command, invalid))
