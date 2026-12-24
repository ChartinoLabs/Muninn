"""Regression checks for IOS-XE multicast, L2, and route lookups."""

import re
from pathlib import Path

import pytest

from muninn import OS, EmptyOutputError, Muninn, ParseError, ParserNotFoundError
from muninn.parsers.iosxe.show_ip_route_default import ShowIpRouteDefaultParser
from muninn.parsers.iosxe.show_ip_route_prefix import ShowIpRoutePrefixParser


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "token"),
    [
        ("show_bridge-domain/002_multiple", "0000.A0FF.0027"),
        ("show_ip_igmp_groups_detail/003_compact", "20.20.20.100"),
        ("show_ipv6_pim_neighbor/001_subinterfaces", "FE80::21A"),
        ("show_xconnect_all/001_ethernet", "UP pri"),
        ("show_ip_route_10.16.2.2/001_ospf", "Repair Path"),
    ],
)
def test_bad_rows(case: str, token: str) -> None:
    """Reject unreadable and duplicate rows with their contents."""
    output = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    row = next(line for line in output.splitlines() if token in line)
    for replacement in ("broken row", f"{row}\n{row}"):
        with pytest.raises(ParseError) as error:
            Muninn.parse(OS.CISCO_IOSXE, command, output.replace(row, replacement, 1))
        bad_row = " ".join(replacement.splitlines()[0].split())
        assert bad_row in " ".join(str(error.value).split())


@pytest.mark.parametrize("os", [OS.CISCO_IOS, OS.CISCO_IOSXE])
def test_lookup_commands(os: OS) -> None:
    """Keep route keywords and the IOS-XE default lookup separate."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates(os, "show ip route bgp")
    for suffix in ("summary", "vrf RED", "vrf RED summary"):
        candidates = runtime.registry.get_parser_candidates(
            os, f"show ip route {suffix}"
        )
        assert all(c.parser_cls is not ShowIpRoutePrefixParser for c in candidates)
    for suffix in ("192.168.4.10", "vrf RED 192.168.4.0/25"):
        output = _capture("show_ip_route_192.168.4.10/001_route_map")
        assert (
            "192.168.4.0/25"
            in runtime.parse(os, f"show ip route {suffix}", output)["routes"]
        )
    (default,) = runtime.registry.get_parser_candidates(os, "show ip route 0.0.0.0")
    assert default.parser_cls is (
        ShowIpRouteDefaultParser if os == OS.CISCO_IOSXE else ShowIpRoutePrefixParser
    )


def test_unconfigured_blocks() -> None:
    """Keep the parent when the CLI omits a subordinate table or segment."""
    output = _capture("show_bridge-domain/001_no_ports").split("Aging-Timer")[0]
    result = Muninn.parse(
        OS.CISCO_IOSXE, "show bridge-domain", output.replace("UP", "Not Running")
    )
    domain = result["bridge_domains"]["4050"]
    assert domain["state"] == "Not Running"
    assert "mac_addresses" not in domain

    output = _capture("show_xconnect_all/001_ethernet").split("mpls")[0]
    result = Muninn.parse(OS.CISCO_IOSXE, "show xconnect all", output)
    assert "segment_2" not in result["xconnects"]["Ethernet0/0"]["pri"]

    output = _capture("show_ipv6_pim_neighbor_Te0_0_4/001_interface").split(
        "Neighbor Address:"
    )[0]
    result = Muninn.parse(OS.CISCO_IOSXE, "show ipv6 pim neighbor Te0/0/4", output)
    assert result["neighbors"] == {"TenGigabitEthernet0/0/4": {}}


def test_igmp_wrapped_flags() -> None:
    """Accept an unfamiliar mode and wrapped flags without a source table."""
    output = _capture("show_ip_igmp_groups_detail/003_compact").split(
        "Group source list:"
    )[0]
    output = output.replace("SSM", "SSM\n       Ac").replace("INCLUDE", "Other Mode")
    result = Muninn.parse(OS.CISCO_IOSXE, "show ip igmp vrf RED groups detail", output)
    member = result["groups"]["232.1.1.1"]["TwentyFiveGigE1/0/3"]
    assert member["group_mode"] == "Other Mode"
    assert member["flags"] == ["SSM", "Ac"]
    assert "sources" not in member


def test_route_variations() -> None:
    """Accept absent paths, textual labels, and wrapped descriptor attributes."""
    command = "show ip route 10.16.2.2"
    output = _capture("show_ip_route_10.16.2.2/001_ospf").replace(
        "52610", "implicit null"
    )
    output = output.replace("prefer-non-rib-labels, ", "other-flag,\n      ")
    route = Muninn.parse(OS.CISCO_IOSXE, command, output)["routes"]["10.16.2.2/32"]
    assert route["sr_incoming_label"] == route["paths"][0]["label"] == "implicit null"
    assert route["paths"][1]["attributes"] == ["other-flag", "merge-labels"]
    header = output.split("Routing Descriptor Blocks:")[0]
    route = Muninn.parse(OS.CISCO_IOSXE, command, header)["routes"]["10.16.2.2/32"]
    assert "paths" not in route


@pytest.mark.parametrize("os", [OS.CISCO_IOS, OS.CISCO_IOSXE])
@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("show ip route 10.0.0.1", "% Network not in table\n"),
        (
            "show ip route vrf Mgmt-vrf 10.0.0.1",
            "Routing Table: Mgmt-vrf\n% Subnet not in table\n",
        ),
    ],
)
def test_no_matching_route(os: OS, command: str, output: str) -> None:
    """Report a lookup without a match as nothing to show."""
    with pytest.raises(EmptyOutputError):
        Muninn.parse(os, command, output)


def test_advertised_without_route_map() -> None:
    """A route can be advertised by a process that has no route map."""
    output = _capture("show_ip_route_192.168.4.10/001_route_map")
    output = re.sub(r"(Advertised by .+) route-map \S+", r"\1", output)
    route = Muninn.parse(OS.CISCO_IOSXE, "show ip route 192.168.4.10", output)
    assert "advertised_by" in route["routes"]["192.168.4.0/25"]
    assert "route_map" not in route["routes"]["192.168.4.0/25"]
