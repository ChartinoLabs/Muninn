"""Edge cases for IOS-XE BGP tables, templates, and route details."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_ROOT = Path(__file__).parent / "iosxe"


def test_cluster_reflection(runtime: Muninn) -> None:
    """Keep a missing Used column absent and accept new reflection states."""
    # BGP portion of ShowBgpAllClusterIds/cli/equal/golden_output_2_output.txt.
    # All three full transcripts include an unrelated VRF command.
    output = """Global cluster-id: 10.64.4.4 (configured: 0.0.0.0)
BGP client-to-client reflection:         Configured    Used
 all (inter-cluster and intra-cluster): ENABLED
 intra-cluster:                         ENABLED       ENABLED

List of cluster-ids:
Cluster-id     #-neighbors C2C-rfl-CFG C2C-rfl-USE
192.168.1.1                2 DISABLED    DISABLED
192.168.2.2                2 DISABLED    DISABLED"""
    command = "show bgp all cluster-ids"
    result = runtime.parse("iosxe", command, output.replace("DISABLED", "PENDING"))
    assert result["all"] == {"configured": "ENABLED"}
    assert result["clusters"]["192.168.2.2"] == {
        "neighbors": 2,
        "configured": "PENDING",
        "used": "PENDING",
    }
    edited = output.replace("2 DISABLED    DISABLED", "- IDLE").replace(
        "ENABLED       ENABLED", "              PENDING"
    )
    result = runtime.parse("iosxe", command, edited + "\r\nR4_iosv#")
    assert result["clusters"]["192.168.1.1"] == {"configured": "IDLE"}
    assert result["intra_cluster"] == {"used": "PENDING"}
    with pytest.raises(ParseError, match="192.168.1.1"):
        runtime.parse("iosxe", command, output.replace("192.168.2.2", "192.168.1.1"))


@pytest.mark.parametrize(
    ("case", "token"),
    [
        ("show_ip_bgp_template_peer-policy/001_local", "maximum-prefix"),
        ("show_ip_bgp_all_dampening_parameters/001_defaults", "Decay Time"),
        ("show_bgp_all_neighbors_10.186.0.2_policy/001_vrf", "route-map"),
        ("show_bgp_all_neighbors_10.4.6.6_received-routes/001_vpn", "10.169.3.0/24"),
        ("show_ip_bgp_l2vpn_evpn_detail/001_ipv6_vtep", "PMSI Attribute"),
        ("show_ip_bgp_vpnv4_vrf_VRF1_detail/001_cost", "0x8801"),
        ("show_ip_bgp_vpnv4_vrf_VRF1_detail/001_cost", "Local"),
        ("show_bgp_all_neighbors_10.4.6.6_received-routes/001_vpn", "33299"),
    ],
)
def test_bad_row(runtime: Muninn, case: str, token: str) -> None:
    """An unreadable row must fail even when other rows are valid."""
    command = case.split("/")[0].replace("_", " ")
    output = (_ROOT / case / "input.txt").read_text()
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, output.replace(token, "unreadable", 1))


def test_dotted_as(runtime: Muninn) -> None:
    """Keep dotted AS numbers and expand abbreviated update sources."""
    case = "show_ip_bgp_template_peer-session/001_local"
    output = (_ROOT / case / "input.txt").read_text()
    output = output.replace("321", "1.321").replace("Loopback0", "Lo0")
    result = runtime.parse("iosxe", "show ip bgp template peer-session", output)
    local = result["templates"]["PEER-SESSION"]["locally_configured_session_commands"]
    assert local["remote_as"] == "1.321"
    assert local["update_source"] == "Loopback0"


def test_neighbor_placeholder(runtime: Muninn) -> None:
    """A missing metric must leave the weight and AS path in place."""
    case = "show_bgp_all_neighbors_10.4.6.6_received-routes/001_vpn"
    output = (_ROOT / case / "input.txt").read_text().replace("2219", " N/A")
    result = runtime.parse(
        "iosxe", "show bgp all neighbors 10.4.6.6 received-routes", output
    )
    table = result["address_families"]["VPNv4 Unicast"]
    path = table["route_distinguishers"]["300:1"]["routes"]["10.169.1.0/24"]["paths"][0]
    assert "metric" not in path and "locprf" not in path
    assert path["weight"] == 0
    assert path["as_path"] == "300 33299 51178 47751 {27016}"


@pytest.mark.parametrize(
    "case",
    [
        "show_ip_bgp_template_peer-policy/001_local",
        "show_ip_bgp_template_peer-session/001_local",
        "show_bgp_all_neighbors_10.186.0.2_policy/001_vrf",
        "show_ip_bgp_all_dampening_parameters/001_defaults",
        "show_bgp_all_neighbors_10.4.6.6_routes/002_zero",
    ],
)
def test_prompts(runtime: Muninn, case: str) -> None:
    """Spaced command echoes and terminal prompts have no data."""
    command = case.split("/")[0].replace("_", " ")
    output = (_ROOT / case / "input.txt").read_text()
    transcript = f"R1# {command}\n{output}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, transcript) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize(
    ("kind", "old", "new", "section"),
    [
        ("policy", "5555 70", "- 70", "policies"),
        ("session", "10 30", "N/A 30", "session_commands"),
    ],
)
def test_template_gaps(
    runtime: Muninn, kind: str, old: str, new: str, section: str
) -> None:
    """Preserve the second parameter when the first one is absent."""
    case = f"show_ip_bgp_template_peer-{kind}/001_local"
    output = (_ROOT / case / "input.txt").read_text()
    edited = "\n".join(
        line.replace(old, new).replace(", index:", ",\n index:")
        for line in output.splitlines()
        if "Local policies:" not in line
    )
    result = runtime.parse("iosxe", f"show ip bgp template peer-{kind}", edited)
    template = result["templates"][f"PEER-{kind.upper()}"]
    assert "local_policy_mask" not in template
    local = template[f"locally_configured_{section}"]
    if kind == "policy":
        assert local["maximum_prefix"] == {"threshold": 70, "restart": 300}
    else:
        assert local["hold_time"] == 30 and "keepalive_interval" not in local


def test_dampening_scope(runtime: Muninn) -> None:
    """Reject inconsistent scopes and conflicting settings within a scope."""
    case = "show_ip_bgp_all_dampening_parameters/001_defaults"
    output = (_ROOT / case / "input.txt").read_text()
    command = "show ip bgp all dampening parameters"
    parsed = runtime.parse("iosxe", command, output.replace("2320", "--"))
    assert "decay_time_seconds" not in parsed["address_families"]["IPv4 Unicast"]
    for bad in ("for vrf VRF1", "for base"):
        with pytest.raises(ParseError, match=bad):
            runtime.parse("iosxe", command, output.replace("for vrf VRF2", bad))
    with pytest.raises(ParseError, match="dampening"):
        runtime.parse("iosxe", command, output + "\ndampening 15 750 2000 60")


@pytest.mark.parametrize("weight", ["-", " "])
def test_path_columns(runtime: Muninn, weight: str) -> None:
    """Do not shift a dotted AS into Weight or a full LocPrf into Path."""
    case = "show_bgp_all_neighbors_10.186.0.2_routes/001_vpn"
    output = (_ROOT / case / "input.txt").read_text()
    output = output.replace(
        "2219    100      0 200", f"2219 123456      {weight} 1.200"
    )
    result = runtime.parse("iosxe", "show bgp all neighbors 10.186.0.2 routes", output)
    table = result["address_families"]["VPNv4 Unicast"]
    path = table["route_distinguishers"]["200:1"]["routes"]["10.1.1.0/24"]["paths"][0]
    assert (path["metric"], path["locprf"]) == (2219, 123456)
    assert "weight" not in path and path["as_path"].startswith("1.200 ")


def test_missing_table_header_and_path(runtime: Muninn) -> None:
    """A scoped table can lack the version, and the last column can be blank."""
    case = "show_bgp_vpnv4_unicast_all_neighbors_192.168.36.119_routes/001_scoped"
    output = (_ROOT / case / "input.txt").read_text().replace("0 60000 i", "0")
    output = output[output.index("Status codes:") :]
    result = runtime.parse("iosxe", case.split("/")[0].replace("_", " "), output)
    routes = result["route_distinguishers"]["5918:51"]["routes"]
    path = routes["172.16.200.100/32"]["paths"][0]
    assert "origin" not in path and "as_path" not in path and path["locprf"] == 100


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Not advertised to any peer", "Not advertised garbage"),
        ("tx pathid: 0x0", "tx pathid: 0x0 garbage"),
        ("vtep-ip:ABCD", "vtep-ip:garbage\nvtep-ip:ABCD"),
        ("rx pathid:", "Community: 1:1\nCommunity: garbage\nrx pathid:"),
    ],
)
def test_invalid_detail(runtime: Muninn, old: str, new: str) -> None:
    """Reject partial matches and repeated path or VTEP fields."""
    case = "show_ip_bgp_l2vpn_evpn_detail/001_ipv6_vtep"
    output = (_ROOT / case / "input.txt").read_text()
    output = output.replace(
        "Advertised to update-groups:\n     1", "Not advertised to any peer"
    )
    with pytest.raises(ParseError, match="garbage|Duplicate"):
        runtime.parse(
            "iosxe", "show ip bgp l2vpn evpn detail", output.replace(old, new)
        )


def test_optional_detail(runtime: Muninn) -> None:
    """A missing epoch and placeholder counters must leave the path intact."""
    case = "show_ip_bgp_l2vpn_evpn_detail/001_ipv6_vtep"
    output = (_ROOT / case / "input.txt").read_text().replace("Refresh Epoch 1", "")
    output = output.replace("length 16", "length --").replace(
        "localpref 100", "localpref -"
    )
    output = output.replace("rx pathid: 0", "rx pathid: -").replace("valid", "idle")
    result = runtime.parse("iosxe", "show ip bgp l2vpn evpn detail", output)
    routes = result["route_distinguishers"]["1.1.1.3:3"]["routes"]
    path = next(iter(routes.values()))["paths"][0]
    assert "rx_pathid" not in path and path["origin_flags"] == ["idle"]
    assert "refresh_epoch" not in path and "localpref" not in path
    assert path["weight"] == 32768 and "length" not in path["pmsi_attribute"]


def test_released_import(runtime: Muninn) -> None:
    """Scoped import handling must leave all-family path sources unchanged."""
    case = "show_bgp_all_detail/001_basic"
    output = (_ROOT / case / "input.txt").read_text()
    output = output.replace("Local", "Local, imported safety path from 1:1:10.0.0.0/8")
    result = runtime.parse("iosxe", "show bgp all detail", output)
    routes = result["address_families"]["IPv4 Unicast"]["routes"]
    assert "imported_from_prefix" not in routes["10.4.1.1/32"]["paths"][0]


@pytest.mark.parametrize(
    "command",
    [
        "show bgp vpnv4 all neighbors 10.4.6.6 received-routes",
        "show bgp vpnv4 vrf VRF1 detail",
        "show ip bgp l2vpn evpn evi 5 route-type 6 0 1.1.1.1",
        "show ip bgp l2vpn evpn route-type 1 03AABB00000002000001",
        "show ip bgp l2vpn evpn route-type 1 03AABB00000002000001 0 200",
    ],
)
def test_unproven_forms(runtime: Muninn, command: str) -> None:
    """Do not register forms absent from the captures."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, "unrecognized")


def test_wrapped_vrf(runtime: Muninn) -> None:
    """A wrapped VRF name belongs to its own instance of the same neighbor."""
    case = "show_bgp_all_neighbors_10.186.0.2_policy/001_vrf"
    output = (_ROOT / case / "input.txt").read_text()
    second = output[output.index("Neighbor:") :].replace(" (VRF1)", "\n (SECOND_VRF)")
    output += "\n" + second.replace("test in", "backup in")
    result = runtime.parse("iosxe", "show bgp all neighbors 10.186.0.2 policy", output)
    families = result["neighbors"]["10.186.0.2"]["address_families"]
    vrfs = families["VPNv4 Unicast"]["vrfs"]
    assert vrfs["VRF1"]["locally_configured_policies"]["route_maps"]["in"] == "test"
    assert (
        vrfs["SECOND_VRF"]["locally_configured_policies"]["route_maps"]["in"]
        == "backup"
    )


def test_compact_without_legend(runtime: Muninn) -> None:
    """Keep the path type separate when the legend is missing."""
    case = "show_bgp_all_neighbors_10.4.6.6_routes/001_external"
    output = (_ROOT / case / "input.txt").read_text()
    edited = "\n".join(line for line in output.splitlines() if "Path type:" not in line)
    command = "show bgp all neighbors 10.4.6.6 routes"
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, output
    )
