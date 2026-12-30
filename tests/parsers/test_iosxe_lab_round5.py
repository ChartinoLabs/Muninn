"""Check IOS-XE 17.15 layouts using lab captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import EmptyOutputError, FeatureNotEnabledError, ParseError

_FIXTURES = Path(__file__).parent / "iosxe"
_ISAKMP = "show crypto isakmp sa detail"
_FRR = "show mpls traffic-eng fast-reroute database"


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


def test_isakmp_wide_row_without_vrf(runtime: Muninn) -> None:
    """A blank I-VRF in a wide row must not shift the settings."""
    text = _capture("show_crypto_isakmp_sa_detail/002_two_sas_one_peer")
    result = runtime.parse("iosxe", _ISAKMP, text.replace("IKE1", "    "))
    sa = result["ipv4_sa"]["connections"]["1003"]
    assert (sa["status"], sa["hash"], sa["dh_group"]) == ("ACTIVE", "sha256", 14)
    assert "capabilities" not in sa


def test_isakmp_legend_only(runtime: Muninn) -> None:
    """The legend and headings alone report no SAs."""
    text = _capture("show_crypto_isakmp_sa_detail/002_two_sas_one_peer")
    rows = [
        line
        for line in text.splitlines()
        if not line.startswith("100") and "Engine-id" not in line
    ]
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", _ISAKMP, "\n".join(rows))


def test_two_rip_processes(runtime: Muninn) -> None:
    """Several processes can print at once, and one can have no interfaces."""
    text = _capture("show_ipv6_rip/002_process")
    other = text.replace('"R5"', '"R6"').replace("GigabitEthernet3", "None")
    processes = runtime.parse("iosxe", "show ipv6 rip", text + other)["processes"]
    assert processes["R5"]["interfaces"] == ["GigabitEthernet3"]
    assert processes["R6"]["interfaces"] == []


def test_frr_without_rows(runtime: Muninn) -> None:
    """Empty sections are reported, and unknown midpoint rows are not dropped."""
    text = _capture("show_mpls_traffic-eng_fast-reroute_database/002_sections")
    row = next(line for line in text.splitlines() if line.startswith("Tunnel1"))
    empty = runtime.parse("iosxe", _FRR, text.replace(row + "\n", ""))
    assert empty == {"tunnel_head_ends": {}}
    with pytest.raises(ParseError):
        runtime.parse("iosxe", _FRR, text.replace("\nP2MP Sub", f"{row}\n\nP2MP Sub"))


@pytest.mark.parametrize(
    ("line", "roles"),
    [
        ("Area border router", {"area_border_router"}),
        ("Autonomous system boundary router", {"as_boundary_router"}),
    ],
)
def test_single_router_role(runtime: Muninn, line: str, roles: set[str]) -> None:
    """A router with one role reports only that role."""
    text = _capture("show_ipv6_protocols/003_router_roles").replace(
        "Area border and autonomous system boundary router", line
    )
    result = runtime.parse("iosxe", "show ipv6 protocols", text)
    ospf = result["protocols"]["ospf 10"]
    assert {"area_border_router", "as_boundary_router"} & ospf.keys() == roles


def test_prefix_pool_lifetimes(runtime: Muninn) -> None:
    """The lifetime line needs a prefix pool to belong to."""
    text = _capture("show_ipv6_dhcp_pool/003_prefix_pool")
    with pytest.raises(ParseError):
        runtime.parse(
            "iosxe", "show ipv6 dhcp pool", text.replace("  Prefix pool: PD-R5\n", "")
        )


@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("show ipv6 pim interface", "No interfaces found."),
        ("show ipv6 mld interface", "No interfaces found."),
        (
            "show ipv6 prefix-list detail",
            "Prefix-list with the last deletion/insertion NOT present",
        ),
        (
            "show segment-routing mpls gb",
            "LABEL-MIN  LABEL_MAX  STATE           DEFAULT   ",
        ),
        (
            "show segment-routing mpls lb",
            "LABEL-MIN  LABEL_MAX  STATE           DEFAULT   ",
        ),
    ],
)
def test_nothing_reported(runtime: Muninn, command: str, output: str) -> None:
    """Replies without entries are empty rather than unreadable."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    ("heading", "value", "expected"),
    [
        ("FiltIn", "10", {"filter_in": "10"}),
        ("FiltOut", "20", {"filter_out": "20"}),
        ("Weight", "100", {"weight": 100}),
        ("RoutemapIn", "RM-IN", {"route_map_in": "RM-IN"}),
        ("RoutemapOut", "RM-OUT", {"route_map_out": "RM-OUT"}),
    ],
)
@pytest.mark.parametrize(
    "address", ["2001:DB8:33::2", "2001:DB8:1111:2222:3333:4444::2"]
)
def test_ipv6_neighbor_columns(
    runtime: Muninn, address: str, heading: str, value: str, expected: dict[str, object]
) -> None:
    """A value belongs to the heading above it, or shifts with a long address."""
    text = _capture("show_ipv6_protocols/003_router_roles")
    rows = text.splitlines()
    index = next(i for i, row in enumerate(rows) if "RoutemapIn" in row)
    column = rows[index].index(heading) - rows[index].index("FiltIn")
    width = rows[index].index("FiltIn") - 4
    rows[index + 1] = f"    {address:<{width - 1}} " + " " * column + value
    result = runtime.parse("iosxe", "show ipv6 protocols", "\n".join(rows))
    bgp = result["protocols"]["bgp 65000"]
    assert bgp["neighbors"] == [address]
    assert bgp["neighbor_policies"] == {address: expected}


@pytest.mark.parametrize("before", ["Match fvrf : any", "Match address local : any"])
def test_ikev2_application_match(runtime: Muninn, before: str) -> None:
    """The application match is read wherever it is printed."""
    text = _capture("show_crypto_ikev2_policy/001_policies")
    text = text.replace(before, f"Match application type : any\n      {before}", 1)
    result = runtime.parse("iosxe", "show crypto ikev2 policy", text)
    assert result["policies"]["default"] == {
        "match_fvrf": "any",
        "match_address_local": "any",
        "match_application_type": "any",
        "proposals": ["default"],
    }


@pytest.mark.parametrize("command", ["show crypto isakmp sa", _ISAKMP])
def test_isakmp_turned_off(runtime: Muninn, command: str) -> None:
    """A disabled feature is reported as such, but not by another command."""
    with pytest.raises(FeatureNotEnabledError):
        runtime.parse("iosxe", command, "ISAKMP is turned off")
    with pytest.raises(ParseError):
        runtime.parse("iosxe", "show version", "ISAKMP is turned off")


@pytest.mark.parametrize(
    ("label", "key"),
    [
        ("NVE status", "nve_status"),
        ("Global Subnet Slicing", "global_subnet_slicing"),
        ("DHCP Relay Flooding Suppression", "dhcp_relay_flooding_suppression"),
    ],
)
def test_evpn_summary_settings(runtime: Muninn, label: str, key: str) -> None:
    """Some platforms and releases print more global settings."""
    text = _capture("show_l2vpn_evpn_summary/003_multihoming")
    result = runtime.parse("iosxe", "show l2vpn evpn summary", text)
    text = text.replace(
        "  MAC Duplication", f"  {label}: Enabled\n  MAC Duplication", 1
    )
    expected = result | {key: "Enabled"}
    assert runtime.parse("iosxe", "show l2vpn evpn summary", text) == expected
