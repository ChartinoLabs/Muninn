"""Routing variants derived from the XR captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr"


def _capture(folder: str) -> str:
    return next((_FIXTURES / folder).glob("001_*/input.txt")).read_text()


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Reuse the command registry."""
    return Muninn()


def test_static_families_and_wrapped_prefix(runtime: Muninn) -> None:
    """Both families can have a default table in one capture."""
    v4 = _capture("show_static_vrf_all_ipv4_topology_detail")
    v6 = _capture("show_static_vrf_all_ipv6_topology_detail")
    prefix = "2001:db8:1111:2222:3333:4444:5555:6666/128"
    text = v4 + v6.replace("2001:3:3:3::3/128", prefix + "\n")
    tables = runtime.parse("ios-xr", "show static topology detail", text)["vrfs"][
        "default"
    ]
    assert "10.4.1.1/32" in tables["IPv4"]["Unicast"]["prefixes"]
    routes = tables["IPv6"]["Unicast"]["prefixes"]
    assert len(routes[prefix]["interface_next_hops"]) == 2
    assert routes[prefix]["next_hops"]["2001:20:2:3::3"]["version"] == 0


def test_bfd_locations(runtime: Muninn) -> None:
    """A second location or parameter section must not overwrite the first."""
    text = _capture("show_bfd_session_destination_10.4.1.1_detail")
    other = text.replace("0/0/CPU0", "0/1/CPU0").replace(
        "Timer Values:", "Other parameters:\n Version: unknown\nTimer Values:"
    )
    sessions = runtime.parse(
        "ios-xr", "show bfd session destination 10.4.1.1 detail", text + other
    )["destinations"]["10.4.1.1"]["GigabitEthernet0/0/0/0"]
    assert set(sessions) == {"0/0/CPU0", "0/1/CPU0"}
    assert sessions["0/1/CPU0"]["transmitted"]["version"] == 1


def test_bfd_ipv6(runtime: Muninn) -> None:
    """A full IPv6 address and an unfamiliar state survive the hardware row."""
    addr = "2001:db8:1111:2222:3333:4444:5555:6666"
    text = (
        _capture("show_bfd_ipv6_session_destination_2001-506--1-1-1-1")
        .replace("2001:506::1:1:1:1", addr)
        .replace("UP", "Negotiating")
    )
    sessions = runtime.parse(
        "ios-xr", f"show bfd ipv6 session destination {addr}", text
    )["destinations"][addr]
    assert len(sessions) == 3
    assert sessions["Bundle-Ether10"]["state"] == "Negotiating"


@pytest.mark.parametrize("detail", ["", " detail"])
def test_parallel_eigrp(runtime: Muninn, detail: str) -> None:
    """A peer seen on two interfaces has separate detail records."""
    cmd = "show eigrp ipv4 neighbors" + detail
    text = (
        _capture(cmd.replace(" ", "_"))
        .replace("10.12.90.1", "10.23.90.3")
        .replace("AS(100)", "AS(1.10)")
    )
    links = runtime.parse("ios-xr", cmd, text)["vrfs"]["default"]["test"]["1.10"][
        "10.23.90.3"
    ]
    assert set(links) == {"GigabitEthernet0/0/0/0.90", "GigabitEthernet0/0/0/1.90"}
    if detail:
        assert links["GigabitEthernet0/0/0/0.90"]["version"] == "23.0/2.0"


def test_rip_routes(runtime: Muninn) -> None:
    """Keep unknown route kinds and parallel learned paths separate."""
    text = _capture("show_rip_database")
    row = next(line for line in text.splitlines() if " via " in line)
    text = text.replace(
        row,
        row
        + "\n"
        + row.replace("/0.100", "/1.100")
        + "\n192.0.2.0/24\n    [5] pending resolution",
    )
    routes = runtime.parse("ios-xr", "show rip database", text)["routes"]
    assert len(routes["172.16.22.0/24"]["via"]["10.1.2.2"]) == 2
    assert routes["192.0.2.0/24"]["other_paths"] == ["[5] pending resolution"]


def test_rip_peers(runtime: Muninn) -> None:
    """An additional peer owns its own statistics."""
    text = _capture("show_rip_interface")
    peer = text[text.index("    10.1.2.2") :].split("\n\n")[0]
    text = text.replace(
        peer, peer + "\n" + peer.replace("2.2", "2.3").replace("4733", "7")
    )
    peers = runtime.parse("ios-xr", "show rip interface", text)["interfaces"][
        "GigabitEthernet0/0/0/0.100"
    ]["peers"]
    assert peers["10.1.2.2"]["routes_discarded"] == 4733
    assert peers["10.1.2.3"]["routes_discarded"] == 7


@pytest.mark.parametrize(
    ("cmd", "key", "value"),
    [("show rip", "invalid_seconds", 31), ("show rip statistics", "rib_updates", 4365)],
)
def test_rip_extra_detail(runtime: Muninn, cmd: str, key: str, value: int) -> None:
    """Additional labels do not change timers or packet counters."""
    text = _capture(cmd.replace(" ", "_")) + "\nAdditional feature: enabled\n"
    assert runtime.parse("ios-xr", cmd, text)[key] == value


def test_rib_families(runtime: Muninn) -> None:
    """Keep separate summaries and the reported counts."""
    text = _capture("show_rib_tables_summary")
    families = runtime.parse(
        "ios-xr",
        "show rib tables summary",
        text + text.replace("IPv4", "IPv6").replace("14\n", "999\n"),
    )["address_families"]
    assert families["IPv6"]["unicast"]["prefixes"] == 999
    assert families["IPv4"]["unicast"]["prefixes"] == 14


def test_rib_wrapped_table(runtime: Muninn) -> None:
    """A long VRF/table name wraps before the SAFI."""
    text = _capture("show_rib_tables").replace(
        "DC-LAN/default", "DC-LAN-with-a-long-name/default\n"
    )
    tables = runtime.parse("ios-xr", "show rib tables", text)["vrfs"]
    assert tables["DC-LAN-with-a-long-name"]["default"]["uni"]["prefix_count"] == 2


def test_bgp_lists(runtime: Muninn) -> None:
    """Collect wrapped and repeated bracketed fields only within their block."""
    text = (
        _capture("show_bgp_nexthops_10.4.16.16")
        .replace("[Not Connected]", "\n    [Not Connected]")
        .replace(
            "[IPv4 Unicast]",
            "[IPv4 Unicast]\n     [IPv6 Unicast]\n    Active Tables: [VPNv4 Unicast]",
        )
    )
    text = text.replace("10.4.16.16", "2001:db8::a")
    hop = runtime.parse("ios-xr", "show bgp nexthops 2001:db8::a", text)["vrfs"][
        "default"
    ]["2001:db8::a"]
    assert hop["status"] == ["Reachable", "Not Connected", "Not Local"]
    assert hop["active_tables"] == ["IPv4 Unicast", "IPv6 Unicast", "VPNv4 Unicast"]


def test_bgp_table(runtime: Muninn) -> None:
    """Collect wrapped flags despite stale counts and extra processing kinds."""
    text = (
        _capture("show_bgp_all_all_nexthops")
        .replace("Nexthop Count: 2", "Nexthop Count: 17")
        .replace("[R][NC]", "[R]\n                [NC]")
        .replace(
            "Gateway Address Family:",
            "Other Processing\n  Time Spent: 99 secs\nGateway Address Family:",
        )
    )
    family = runtime.parse("ios-xr", "show bgp all all nexthops", text)[
        "address_families"
    ]["IPv6 Unicast"]
    assert family["nexthop_count"] == 17
    assert family["nexthops"]["2000:108:10:10::1"]["e0800000"]["status"] == [
        "R",
        "NC",
        "NL",
    ]
    assert family["processing"]["last_notification"]["time_spent_seconds"] == 0


def test_dampened_ipv6(runtime: Muninn) -> None:
    """A wrapped network and blank network column both identify the same prefix."""
    text = (
        _capture("show_bgp_dampened-paths")
        .replace("80.21.1.0/30", "2001:db8:abcd:1234::/64\n")
        .replace("5000 ?", "1.20 ?\n*d                  2001:db8::2 00:05:00 2.30 i")
    )
    peers = runtime.parse("ios-xr", "show bgp dampened-paths", text)["networks"][
        "2001:db8:abcd:1234::/64"
    ]
    assert peers["80.11.10.2"]["as_path"] == "1.20"
    assert peers["2001:db8::2"]["as_path"] == "2.30"


def test_prefix_attributes(runtime: Muninn) -> None:
    """Keep textual labels, peer lists, and wrapped cluster and origin attributes."""
    text = (
        _capture("show_bgp_ipv4_unicast_101.0.0.1_32")
        .replace("101.0.0.1/32", "2001:db8::/64")
        .replace("Versions:", "Local Label: implicit-null\nVersions:")
        .replace("192.168.214.2", "2001:db8::2\n    2001:db8::3")
        .replace("10.0.0.15, ", "10.0.0.15,\n          ")
        .replace("valid, internal", "valid,\n        internal")
        .replace("Origin IGP", "Received Label explicit-null\n      Origin IGP")
        .replace("2 available", "7 available")
    )
    result = runtime.parse("ios-xr", "show bgp ipv6 unicast 2001:db8::/64", text)
    assert result["paths_available"] == 7 and len(result["paths"]) == 2
    assert result["local_label"] == "implicit-null"
    path = result["paths"]["1"]
    assert path["advertised_peers"]["IPv4 Unicast"] == ["2001:db8::2", "2001:db8::3"]
    assert path["received_label"] == "explicit-null"
    assert path["cluster_list"] == ["10.0.0.13", "10.0.0.15", "10.0.0.11"]
    assert "best" in path["status"]


def test_prefix_groups(runtime: Muninn) -> None:
    """Keep update groups distinct from an asdot path."""
    text = (
        _capture("show_bgp_vrf_ipv4_unicast_prefix")
        .replace("    0.2", "    0.2\n    0.3 0.4")
        .replace("65371 65372 1861 1862 963", "1.2 3.4")
    )
    path = runtime.parse(
        "ios-xr", "show bgp vrf default ipv4 unicast 0.0.0.1/16", text
    )["paths"]["1"]
    assert path["advertised_groups"]["CE"] == ["0.2", "0.3", "0.4"]
    assert path["as_path"] == "1.2 3.4"


def test_cef_unknown_path(runtime: Muninn) -> None:
    """Text labels and other path types are data."""
    text = (
        _capture("show_cef_vrf_default_ipv4_10.0.88.65_32_detail")
        .replace("weight 0, class 0", "backup adjacency")
        .replace("24163", "implicit-null")
        .replace("{None}", "{16000\n        16001}")
        .replace(
            "remote adjacency\n", "next hop policy backup only\n    remote adjacency\n"
        )
    )
    path = runtime.parse("ios-xr", "show cef 10.0.88.65/32 detail", text)["paths"]["0"]
    assert path["path_type"] == "backup adjacency"
    assert path["local_label"] == "implicit-null"
    assert path["labels_imposed"] == ["16000", "16001"]


def test_cef_sid_list(runtime: Muninn) -> None:
    """Wrapped SID lists retain the IPv6 addresses."""
    text = _capture("show_cef_vrf_srv6_l3vpn_be_ipv6_fd00--3_128_detail").replace(
        "e003::}", "e003::\n        2001:db8::2}"
    )
    path = runtime.parse("ios-xr", "show cef ipv6 fd00::3/128 detail", text)["paths"][
        "0"
    ]
    assert path["sid_list"] == ["fc00:c000:2003:e003::", "2001:db8::2"]


@pytest.mark.parametrize("kind", ["lsp", "spf"])
def test_isis_wrapped_triggers(runtime: Muninn, kind: str) -> None:
    """Wrapped triggers stay on their original dated event."""
    cmd = f"show isis {kind}-log"
    text = _capture(cmd.replace(" ", "_"))
    trigger = "DELADJ" if kind == "lsp" else "PREFIXBAD"
    text = text.replace(trigger, trigger + "\n" + " " * 58 + "MORE OTHER", 1)
    level = runtime.parse("ios-xr", cmd, text)["instances"]["TEST"]["2"]
    if kind == "lsp":
        event = level["Fri Oct  4 2019"]["16:10:11.734"]
    else:
        event = level["IPv4 Unicast"]["Tue Oct  8 2019"]["00:00:17.514"]
    assert event["triggers"] == [trigger, "MORE", "OTHER"]


def test_isis_topology(runtime: Muninn) -> None:
    """Additional topology names start separate blocks."""
    text = _capture("show_isis_protocol").replace(
        "  SRLB allocated:",
        "    IPv6 Unicast Flexible Algorithm 128\n"
        "      Level-2\n        Metric: 27\n  SRLB allocated:",
    )
    topologies = runtime.parse("ios-xr", "show isis protocol", text)["vrfs"]["default"][
        "TEST"
    ]["topologies"]
    assert topologies["IPv4 Unicast"]["levels"]["2"]["metric"] == 100000
    assert (
        topologies["IPv6 Unicast Flexible Algorithm 128"]["levels"]["2"]["metric"] == 27
    )


def test_isis_frr(runtime: Muninn) -> None:
    """Printed totals are independent of priority counts."""
    text = _capture("show_isis_fast-reroute_summary").replace(
        "6          10", "6          20"
    )
    levels = runtime.parse("ios-xr", "show isis fast-reroute summary", text)[
        "instances"
    ]["SR"]["IPv4 Unicast"]
    assert levels["L1"]["unprotected"]["total"] == 20


def test_isis_locator(runtime: Muninn) -> None:
    """Keep repeated locator names in distinct processes."""
    text = _capture("show_isis_segment-routing_srv6_locators")
    cmd = "show isis segment-routing srv6 locators"
    result = runtime.parse(
        "ios-xr",
        cmd,
        text + text.replace("IS-IS 1", "IS-IS 2").replace("Active", "Waiting"),
    )
    assert result["instances"]["2"]["ALGO_128"]["status"] == "Waiting"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", cmd, text + text)


def test_cef_parallel_resolutions(runtime: Muninn) -> None:
    """An extra adjacency and a second resolution belong to the same path."""
    text = _capture("show_cef_10.4.16.16_32_detail")
    row = next(line for line in text.splitlines() if "Te0/4/0/15.1 " in line)
    text = text.replace(
        row,
        row
        + "\n"
        + row.replace(".1 labels imposed {None}", ".88 labels imposed {100}")
        + "\n    next hop 2001:db8::2 via 2001:db8::/64",
    )
    text = text.replace("[flags 0x0]", "[flags 0x0\n       backup]", 1).replace(
        "0 1 2 3 4 5 6", "0 1 2 3\n      4 5 6"
    )
    result = runtime.parse("ios-xr", "show cef 10.4.16.16/32 detail", text)
    assert result["load_distribution"].split() == list(map(str, range(32)))
    path = result["paths"]["0"]
    assert path["flags"] == "0x0 backup"
    hops = path["next_hops"]
    assert hops["2001:db8::2"]["resolved_via"] == "2001:db8::/64"
    links = hops["10.55.0.2/32"]["interfaces"]
    assert links["TenGigabitEthernet0/4/0/15.88"] == ["100"]
    assert "TenGigabitEthernet0/4/0/15.1" in links


def test_bgp_path_boundaries(runtime: Muninn) -> None:
    """A new path with different wording starts its own attribute block."""
    text = _capture("show_bgp_ipv4_unicast_101.0.0.1_32")
    text = text.replace(
        "Path #2: Received by speaker 0", "Path #2: locally originated"
    ).replace("Behavior:63", "Behavior:End.DT4")
    text = text.replace(
        "Originator:", "Community: 10:1\n        10:2\n      Originator:"
    )
    text = text.replace("101.0.0.1/32", "2001:db8::/64")
    paths = runtime.parse(
        "ios-xr", "show bgp vrf red ipv6 unicast 2001:db8::/64", text
    )["paths"]
    assert paths["1"]["local_path_id"] == 1
    assert paths["2"]["local_path_id"] == 0
    assert paths["2"]["community"] == "10:1 10:2"
    assert paths["2"]["sids"]["fc00:c000:1001:e008::"]["behavior"] == "End.DT4"


def test_bgp_nexthop_tables(runtime: Muninn) -> None:
    """A next hop can resolve in more than one table."""
    text = _capture("show_bgp_all_all_nexthops")
    row = next(line for line in text.splitlines() if line.startswith("108.10"))
    text = text.replace(row, row + "\n" + row.replace("e0000000", "e0000001"), 1)
    family = runtime.parse("ios-xr", "show bgp all all nexthops", text)[
        "address_families"
    ]["VPNv4 Unicast"]
    assert set(family["nexthops"]["108.10.10.1"]) == {"e0000000", "e0000001"}


def test_rip_address_boundaries(runtime: Muninn) -> None:
    """New prefix and peer addresses reset the previous detail targets."""
    text = _capture("show_rip_database").replace("172.16.11.0/24", "2001:db8::/64")
    routes = runtime.parse("ios-xr", "show rip database", text)["routes"]
    assert routes["172.16.1.0/24"]["distance"] == 0
    assert routes["2001:db8::/64"]["distance"] == 1
    text = _capture("show_rip_interface").replace(
        "GigabitEthernet0/0/0/1.100",
        "    2001:db8::1\n    uptime (sec): 8    version: 2\n"
        "GigabitEthernet0/0/0/1.100",
    )
    peers = runtime.parse("ios-xr", "show rip interface", text)["interfaces"][
        "GigabitEthernet0/0/0/0.100"
    ]["peers"]
    assert peers["2001:db8::1"]["uptime_seconds"] == 8
    assert peers["10.1.2.2"]["uptime_seconds"] == 2


def test_bgp_repeated_attributes(runtime: Muninn) -> None:
    """Separate extra next hops and SIDs and collect the whole AS path."""
    text = _capture("show_bgp_ipv4_unicast_101.0.0.1_32")
    text = text.replace("  Local\n", "  64512 64513\n    1.3 1.4\n")
    text = text.replace(
        "      Origin IGP",
        "    2001:db8::a (metric 8) from 2001:db8::b (10.0.0.2)\n      Origin IGP",
    )
    text = text.replace(
        "T:1(Sid structure):",
        "T:1(Sid structure):\n"
        "        T:1(Sid information), Sid:2001:db8::4, Behavior:End, SS-TLV Count:0",
    )
    path = runtime.parse("ios-xr", "show bgp ipv4 unicast 101.0.0.1/32", text)["paths"][
        "1"
    ]
    assert path["as_path"] == "64512 64513 1.3 1.4"
    assert path["next_hop"] == "fc00:a000:1000::1"
    assert path["additional_next_hops"]["2001:db8::a"]["2001:db8::b"]["metric"] == 8
    assert path["sids"]["2001:db8::4"]["behavior"] == "End"
    assert path["sids"]["fc00:c000:1001:e008::"]["structure_type"] == 1


def test_repeated_bgp_labels(runtime: Muninn) -> None:
    """Keep repeated flag and community lines in their own records."""
    text = (
        _capture("show_bgp_nexthops_10.4.16.16")
        .replace("Nexthop Flags: 0x00000000", "Nexthop Flags: A B\n  Nexthop Flags: C")
        .replace("Status: [Reachable]", "Status:\n       [Reachable]")
    )
    hop = runtime.parse("ios-xr", "show bgp nexthops 10.4.16.16", text)["vrfs"][
        "default"
    ]["10.4.16.16"]
    assert hop["flags"] == "A B C"
    assert hop["status"] == ["Reachable", "Not Connected", "Not Local"]
    text = _capture("show_bgp_vrf_ipv4_unicast_prefix").replace(
        "Extended community: RT:65368:957",
        "Extended community: RT:65368:957\n      Extended community: RT:1:2",
        1,
    )
    paths = runtime.parse("ios-xr", "show bgp vrf VRF-1 ipv4 unicast 0.0.0.1/16", text)[
        "paths"
    ]
    assert paths["1"]["extended_community"] == "RT:65368:957 RT:1:2"
    assert paths["2"]["extended_community"] == "RT:65368:957"


_CEF_COMMAND = "show cef vrf default ipv4 10.0.88.65/32 detail"


def test_cef_fast_reroute(runtime: Muninn) -> None:
    """Protected and TI-LFA paths keep their own attributes and forwarding details."""
    text = _capture("show_cef_vrf_default_ipv4_10.0.88.65_32_detail")
    block = text[text.index("   via ") : text.index("    Load distribution:")]
    primary = (
        block.replace("8 dependencies", "9 dependencies")
        .replace("class 0 [flags 0x0]", "class 0, protected [flags 0x400]")
        .replace("path-idx 0 NHID", "path-idx 0 bkup-idx 1 NHID")
    )
    backup = (
        block.replace(
            "weight 0, class 0 [flags 0x0]",
            "weight 2, class 3, backup (TI-LFA) [flags 0xb00]",
        )
        .replace("path-idx 0 NHID 0x0", "path-idx 1 NHID 0x1")
        .replace("24163", "24164")
    )
    paths = runtime.parse(
        "ios-xr", _CEF_COMMAND, text.replace(block, primary + backup)
    )["paths"]
    assert set(paths) == {"0", "1"}
    assert paths["0"]["path_type"] == "protected"
    assert paths["0"]["flags"] == "0x400"
    assert paths["0"]["nhid"] == "0x0"
    assert paths["0"]["pointers"] == ["0x5ad9dd40", "0x0"]
    assert paths["0"]["weight"] == paths["0"]["traffic_class"] == 0
    assert paths["1"]["path_type"] == "backup (TI-LFA)"
    assert paths["1"]["weight"] == 2
    assert paths["1"]["traffic_class"] == 3
    assert paths["1"]["flags"] == "0xb00"
    assert paths["1"]["local_label"] == 24164


@pytest.mark.parametrize(
    "bad",
    [
        "via unknown",
        "via 192.0.2.1, 9 dependencies, weight unknown [flags 0x0]\n"
        "    path-idx 9 NHID 0x0 [0x1 0x2]",
        "via 192.0.2.1, 9 dependencies, recursive [flags 0x0]\n    path-idx 9 unknown",
        "via unknown\n    path-idx 9 NHID 0x0 [0x1 0x2]",
        "via unknown [flags unfinished\n    path-idx 9 NHID 0x0 [0x1 0x2]",
    ],
)
def test_cef_skip_path(runtime: Muninn, bad: str) -> None:
    """Only a capture with no usable advertised path fails."""
    text = _capture("show_cef_vrf_default_ipv4_10.0.88.65_32_detail")
    block = text[text.index("   via ") : text.index("    Load distribution:")]
    skipped = bad + "\n    local label 999\n"
    expected = runtime.parse("ios-xr", _CEF_COMMAND, text)
    mixed = text.replace(block, skipped + block + skipped)
    assert runtime.parse("ios-xr", _CEF_COMMAND, mixed) == expected
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", _CEF_COMMAND, text.replace(block, skipped))


def test_cef_unfamiliar_labels(runtime: Muninn) -> None:
    """Unknown descriptions leave the path and hash table usable."""
    text = _capture("show_cef_vrf_default_ipv4_10.0.88.65_32_detail")
    text = text.replace("Prefix Len 32,", "Prefix Len unavailable,").replace(
        "Load distribution: 0 (refcount 115)", "Load distribution: unavailable"
    )
    result = runtime.parse("ios-xr", _CEF_COMMAND, text)
    assert "prefix_length" not in result and "load_distribution" not in result
    assert result["hashes"]["0"]["address"] == "remote"
    assert result["paths"]["0"]["local_label"] == 24163


def test_optional_routing_descriptions(runtime: Muninn) -> None:
    """Skip unsupported descriptions and retain the surrounding fields."""
    text = _capture("show_bgp_nexthops_10.4.16.16").replace(
        "Metric: 0", "Metric: not calculated"
    )
    hop = runtime.parse("ios-xr", "show bgp nexthops 10.4.16.16", text)["vrfs"][
        "default"
    ]["10.4.16.16"]
    assert "metric" not in hop and hop["reference_count"] == 1


def test_eigrp_unknown_version(runtime: Muninn) -> None:
    """Keep the neighbor and subsequent version lines."""
    text = _capture("show_eigrp_ipv4_neighbors_detail").replace(
        "Version 8.0/1.2,", "Version not advertised,"
    )
    peers = runtime.parse("ios-xr", "show eigrp ipv4 neighbors detail", text)["vrfs"][
        "default"
    ]["test"]["100"]
    first = peers["10.23.90.3"]["GigabitEthernet0/0/0/1.90"]
    assert "version" not in first and first["bfd"] == "disabled"
    assert peers["10.12.90.1"]["GigabitEthernet0/0/0/0.90"]["prefixes"] == 3


def test_rip_unknown_timers(runtime: Muninn) -> None:
    """Independent timers remain usable."""
    text = _capture("show_rip").replace("Timers: Update:", "Timers: suspended")
    rip = runtime.parse("ios-xr", "show rip", text)
    assert "update_seconds" not in rip and rip["invalid_seconds"] == 31


def test_rip_unknown_peer_descriptions(runtime: Muninn) -> None:
    """An identified peer survives when neither description is recognized."""
    text = (
        _capture("show_rip_interface")
        .replace("uptime (sec): 2", "uptime (sec): unknown")
        .replace("packets discarded: 0", "packets discarded: unavailable")
    )
    interfaces = runtime.parse("ios-xr", "show rip interface", text)["interfaces"]
    assert interfaces["GigabitEthernet0/0/0/0.100"]["peers"]["10.1.2.2"] == {}
    assert interfaces["GigabitEthernet0/0/0/1.100"]["total_packets_received"] == 0


def test_routing_table_column_counts(runtime: Muninn) -> None:
    """Truncated neighbor and extra hash columns are still errors."""
    text = _capture("show_eigrp_ipv4_neighbors_detail").replace("01:43:15", "")
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show eigrp ipv4 neighbors detail", text)
    text = _capture("show_cef_vrf_default_ipv4_10.0.88.65_32_detail").replace(
        "         remote\n", "         remote extra\n"
    )
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", _CEF_COMMAND, text)


def test_bfd_unknown_interval_wording(runtime: Muninn) -> None:
    """A known interval label is consumed even if its value is unfamiliar."""
    text = _capture("show_bfd_session_destination_10.4.1.1_detail").replace(
        "Number of intervals=100,", "Number of intervals=unavailable,", 1
    )
    session = runtime.parse(
        "ios-xr", "show bfd session destination 10.4.1.1 detail", text
    )["destinations"]["10.4.1.1"]["GigabitEthernet0/0/0/0"]["0/0/CPU0"]
    stats = session["statistics"]["async"]
    assert stats["Tx"] == {"last_packet_ago": "48 ms"}
    assert stats["Rx"]["intervals"] == 100


def test_cef_named_vrf_adjacency(runtime: Muninn) -> None:
    """Keep a host adjacency in its named VRF."""
    text = _capture("show_cef_vrf_all_brief").replace(
        "VRF: RED", "10.1.1.2/32         10.1.1.2/32         Loopback1\nVRF: RED"
    )
    result = runtime.parse("ios-xr", "show cef vrf all brief", text)
    assert result["vrfs"]["BLUE"]["adjacencies"]["10.1.1.2/32"] == ["Loopback1"]


def test_carving_remote_label(runtime: Muninn) -> None:
    """Index remote split horizon labels by next hop in the carving view."""
    text = _capture("show_evpn_ethernet-segment_carving_detail").replace(
        "  Local SHG filters",
        "  Remote SHG labels : 1\n    24012 : nexthop 10.99.99.4\n  Local SHG filters",
    )
    result = runtime.parse("ios-xr", "show evpn ethernet-segment carving detail", text)
    assert result["Bundle-Ether601"]["remote_labels"] == {"10.99.99.4": 24012}
