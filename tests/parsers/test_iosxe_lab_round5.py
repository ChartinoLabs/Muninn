"""Check IOS-XE 17.15 layouts using lab captures."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import EmptyOutputError, ParseError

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
