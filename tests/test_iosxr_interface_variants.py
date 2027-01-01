"""Exercise variations of captured IOS-XR interface and neighbor output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers" / "cisco_iosxr"
GI = "GigabitEthernet0/0/0/0"


def _capture(folder: str, case: str = "001") -> str:
    return next((FIXTURES / folder).glob(f"{case}_*/input.txt")).read_text()


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Use the registered parsers for all variants."""
    return Muninn()


def test_bundle_members(runtime: Muninn) -> None:
    """Keep member rows independently of the advertised total."""
    raw = _capture("show_interfaces_detail").replace("10.0.1.1/30", "2001:db8::1/64")
    row = next(line for line in raw.splitlines() if GI in line)
    raw = raw.replace(
        row,
        row + "\n" + row.replace(GI, "Gi0/0/0/9").replace("Active", "Hot standby"),
        1,
    )
    bundle = runtime.parse("ios-xr", "show interfaces detail", raw)["interfaces"][
        "Bundle-Ether10"
    ]
    assert bundle["ip_address"] == "2001:db8::1"
    assert bundle["prefix_length"] == 64
    assert bundle["bundle_member_count"] == 1
    assert bundle["bundle_members"][GI]["speed"] == "1000Mb/s"
    assert bundle["bundle_members"]["GigabitEthernet0/0/0/9"]["state"] == "Hot standby"


def test_accounting_protocol(runtime: Muninn) -> None:
    """Protocol labels may span words or wrap above their counters."""
    raw = (
        _capture("show_interfaces_accounting")
        .replace("IPV4_UNICAST", "IPv6 unicast", 1)
        .replace("IPV4_MULTICAST", "IPV6_MULTICAST\n", 1)
    )
    table = runtime.parse("ios-xr", "show interfaces accounting", raw)["interfaces"][GI]
    assert table["IPv6 unicast"]["packets_in"] == 19254
    assert table["IPV6_MULTICAST"]["packets_out"] == 10514


def test_ipv6_continuations(runtime: Muninn) -> None:
    """Address attributes and multicast groups can span multiple rows."""
    raw = _capture("show_ipv6_interface").replace(
        " [TENTATIVE] with route-tag 10",
        "\n          [TENTATIVE]\n          with route-tag 10 [NEW]",
        1,
    )
    raw = raw.replace(
        "ff02::2 ff02::1",
        "ff02::2\n      Joined group address(es): ff02::1\n          FF02::5",
        1,
    )
    raw = raw.replace(" [TENTATIVE]", " [TENTATIVE]\n          [ND-DAD]", 1)
    entry = runtime.parse("ios-xr", "show ipv6 interface", raw)["vrfs"]["VRF1"][GI]
    assert entry["joined_groups"] == ["ff02::2", "ff02::1", "FF02::5"]
    assert entry["link_local_flags"] == ["TENTATIVE", "ND-DAD"]
    address = entry["global_unicast"]["2001:db8:4:4::4"]
    assert address["flags"] == ["TENTATIVE", "NEW"]
    assert address["route_tag"] == 10


def test_ipv6_unfamiliar_details(runtime: Muninn) -> None:
    """A status alone and an unknown block must not corrupt another interface."""
    raw = _capture("show_ipv6_interface").replace(
        "IPv6 is disabled, link-local address unassigned", "IPv6 is disabled", 1
    )
    raw += "\nUnknown0 is up, ipv6 protocol is down, new context\n  IPv6 is isolated\n"
    entries = runtime.parse("ios-xr", "show ipv6 interface", raw)["vrfs"]["default"]
    assert entries["MgmtEth0/0/CPU0/0"]["ipv6_status"] == "disabled"
    assert entries["GigabitEthernet0/0/0/6"]["ipv6_status"] == "disabled"


def test_neighbor_locations(runtime: Muninn) -> None:
    """Preserve full-width wrapped addresses and per-location adjacencies."""
    raw = _capture("show_ipv6_neighbors_detail")
    address = "2001:0db8:1234:5678:1234:5678:1234:5678"
    row = next(line for line in raw.splitlines() if line.startswith("2001:"))
    multi = next(line for line in raw.splitlines() if line.startswith("[Mcast"))
    raw = raw.replace(row, row + "\n" + row.replace("0/0/CPU0", "0/1/CPU0"))
    raw = raw.replace(
        row.split()[0],
        address
        + "\n*Dec 18 10:00:00.000: %SYS-5-CONFIG_I: Configured from console by vty0\n",
    )
    raw += "\n" + multi.replace("0/0/CPU0", "0/1/CPU0")
    data = runtime.parse("ios-xr", "show ipv6 neighbors detail", raw)
    assert set(data["neighbors"][address][GI]) == {"0/0/CPU0", "0/1/CPU0"}
    assert set(data["multicast_adjacencies"][GI]) == {"0/0/CPU0", "0/1/CPU0"}
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show ipv6 neighbors detail", raw + "\n" + multi)


def test_arp_interfaces(runtime: Muninn) -> None:
    """The same IP on another interface has its own ARP state."""
    raw = _capture("show_arp_detail")
    row = next(line for line in raw.splitlines() if line.startswith("10.1.2.1"))
    raw += "\n" + row.replace(GI, "Gi0/0/0/9").replace("Dynamic", "Static")
    table = runtime.parse("ios-xr", "show arp detail", raw)["nodes"]["0/0/CPU0"][
        "10.1.2.1"
    ]
    assert table[GI]["state"] == "Dynamic"
    assert table["GigabitEthernet0/0/0/9"]["state"] == "Static"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show arp detail", raw + "\n" + row)


def test_arp_counter_wrap(runtime: Muninn) -> None:
    """Collect wrapped counters without assuming every cache type is known."""
    raw = (
        _capture("show_arp_traffic_detail")
        .replace("108 replies (", "108 replies\n    (", 1)
        .replace(
            "Dynamic: 2, Interface: 2", "Dynamic: 2, New: 99,\n    Interface: 3", 1
        )
    )
    node = runtime.parse("ios-xr", "show arp traffic detail", raw)["nodes"]["0/0/CPU0"]
    assert node["interface"] == 3
    assert node["total_entries"] == 4
    assert node["gratuitous"] == 2


@pytest.mark.parametrize("command", ["show lldp entry *", "show lldp neighbors detail"])
def test_lldp_shared_port(runtime: Muninn, command: str) -> None:
    """Keep all neighbors, repeated address blocks and the printed count."""
    raw = _capture("show_lldp_entry_all").replace(
        "Local Interface: GigabitEthernet0/0/0/1", "Local Interface: " + GI
    )
    raw = raw.replace(
        " IPv4 address: 10.1.2.1",
        " IPv4 address: 10.1.2.1\nManagement Addresses:\nIPv6 address: 2001:db8::5\n"
        "  Peer MAC Address: 00:11:22:33:44:55",
    )
    raw = raw.replace("Total entries displayed: 2", "Total entries displayed: 8")
    data = runtime.parse("ios-xr", command, raw)
    assert data["total_entries"] == 8
    chassis = data["neighbors"][GI]
    second = chassis["5e00.80ff.020b"]["Ethernet1/2"]
    hold_field = "hold_time_seconds" if command.endswith("*") else "hold_time"
    assert second[hold_field] == 120
    first = chassis["001e.49ff.24f7"]["GigabitEthernet2"]
    assert "chassis_id" not in first
    assert "port_id" not in first
    assert first["management_addresses"] == ["10.1.2.1", "2001:db8::5"]
    assert first["peer_mac_address"] == "00:11:22:33:44:55"


def test_lldp_interface_header(runtime: Muninn) -> None:
    """Management port names contain nonnumeric location components."""
    raw = (
        _capture("show_lldp_interface")
        .replace("GigabitEthernet0/0/0/1", "MgmtEth0/RP0/CPU0/0")
        .replace("IDLE", "WAIT: START", 1)
    )
    data = runtime.parse("ios-xr", "show lldp interface", raw)["interfaces"]
    assert data[GI]["tx_state"] == "WAIT: START"
    assert data["MgmtEth0/RP0/CPU0/0"]["tx_state"] == "IDLE"


def test_lldp_clear(runtime: Muninn) -> None:
    """A clear time may be a word instead of an elapsed number of seconds."""
    raw = _capture("show_lldp_traffic").replace("3 seconds", "never")
    result = runtime.parse("ios-xr", "show lldp traffic", raw)
    assert result["last_clear"] == "never"
    assert "last_clear_seconds" not in result


def test_acl_wrapping(runtime: Muninn) -> None:
    """Keep free text remarks and wrapped IPv6 matches in the right rule."""
    raw = (
        _capture("show_access-lists_afi-all")
        .replace("host 2001:1::2", "\n       host 2001:1::2")
        .replace(
            "ipv6 access-list ipv6_acl", "ipv6 access-list ipv6_acl\n 5 remark transit"
        )
    )
    table = runtime.parse("ios-xr", "show access-lists afi-all", raw)["access_lists"][
        "ipv6"
    ]["ipv6_acl"]
    assert table["5"] == {"action": "remark", "match": "transit"}
    assert table["20"]["match"] == "host 2001::1 host 2001:1::2"


def test_policy_class_variants(runtime: Muninn) -> None:
    """Unfamiliar class statistics stay separate from recognized counters."""
    raw = (
        _capture("show_policy-map_interface_TenGigE0_2_0_3")
        .replace("Class cap", "Class cap\n  New statistics: Class cap")
        .replace(
            "Class class-default",
            "Class future\n  New statistics: experimental mode\nClass class-default",
        )
        .replace(": 44", ": default")
    )
    classes = runtime.parse("ios-xr", "show policy-map interface TenGigE0/2/0/3", raw)[
        "interfaces"
    ]["TenGigabitEthernet0/2/0/3"]["output"]["classes"]
    assert classes["cap"]["queue_id"] == "default"
    assert classes["cap"]["details"] == "New statistics: Class cap"
    assert classes["future"]["details"] == "New statistics: experimental mode"
    assert classes["class-default"]["traffic"]["matched"]["packets"] == 0


def test_optics_unfamiliar_diagnostic(runtime: Muninn) -> None:
    """An unrelated threshold is not a row of the four-column limits table."""
    raw = _capture("show_controllers_optics_0_0_1_2").replace(
        "Optics Status", "Optics Status\n   Future Threshold(mode) = Auto"
    )
    result = runtime.parse("ios-xr", "show controllers optics 0/0/1/2", raw)
    assert result["measurements"]["frequency_thz"] == 191.3


def test_lacp_peer(runtime: Muninn) -> None:
    """Local and remote ports can share a name and the peer can use IPv6."""
    raw = (
        _capture("show_lacp", "002")
        .replace("10.100.0.13", "2001:db8::13")
        .replace("Te0/1/0/8", "Te0/1/0/6")
    )
    bundle = runtime.parse("ios-xr", "show lacp", raw)["bundles"]["Bundle-Ether13"]
    port = "TenGigabitEthernet0/1/0/6"
    assert bundle["local"][port]["selection"] == "Selected"
    assert bundle["peers"]["2001:db8::13"]["ports"][port]["selection"] == "Standby"


@pytest.mark.parametrize(
    ("folder", "old", "new"),
    [
        ("show_lacp_system-id", "0x0064", "0xab01"),
        ("show_lldp", "ACTIVE", "INITIALIZING"),
        ("show_ethernet_tags", ".1Q:200-300", ".1Q:200,300"),
        ("show_access-lists_ethernet-services", "permit any any", "deny any any"),
    ],
)
def test_column_values(runtime: Muninn, folder: str, old: str, new: str) -> None:
    """Changing a column value does not change the format."""
    raw = _capture(folder)
    command = folder.replace("_", " ")
    result = runtime.parse(
        "ios-xr", command, raw.replace(old, new, 1) + "\n  Unfamiliar detail: ignored"
    )
    if folder == "show_access-lists_ethernet-services":
        assert result["access_lists"]["ethernet-services"]["eth_acl"]["10"] == {
            "action": "deny",
            "match": "any any",
        }
    else:
        assert new in str(result)


def test_arp_extra_counter(runtime: Muninn) -> None:
    """A new counter in a labeled row must not shift later numbers."""
    raw = _capture("show_arp_traffic_detail").replace(
        "0 proxy, 0 local proxy", "3 proxy, 88 suppressed, 4 local proxy", 1
    )
    node = runtime.parse("ios-xr", "show arp traffic detail", raw)["nodes"]["0/0/CPU0"]
    assert (node["proxy"], node["local_proxy"], node["gratuitous"]) == (3, 4, 2)


def test_unfamiliar_policy(runtime: Muninn) -> None:
    """A new direction with a new kind of class cannot reuse the old class."""
    raw = _capture("show_policy-map_interface_TenGigE0_2_0_3")
    raw += (
        "\nTenGigE0/2/0/3 direction ingress: service X"
        "\nClass cap\n  Custom metric: high"
    )
    policies = runtime.parse("ios-xr", "show policy-map interface TenGigE0/2/0/3", raw)[
        "interfaces"
    ]["TenGigabitEthernet0/2/0/3"]
    assert policies["ingress"]["classes"]["cap"]["details"] == "Custom metric: high"
    assert policies["output"]["classes"]["cap"]["queue_id"] == 44


def test_lldp_wrapped_capabilities(runtime: Muninn) -> None:
    """An unfamiliar address type does not hide the following IPv6 address."""
    raw = (
        _capture("show_lldp_entry_all")
        .replace("System Capabilities: B,R", "System Capabilities: B,\n   R", 1)
        .replace(
            " IPv4 address: 10.1.2.1",
            " IPv4 address: 10.1.2.1\n  Other address: unknown\n"
            "  IPv6 address: 2001:db8::ff",
        )
    )
    port = runtime.parse("ios-xr", "show lldp entry *", raw)["neighbors"][GI][
        "001e.49ff.24f7"
    ]["GigabitEthernet2"]
    assert port["system_capabilities"] == "B, R"
    assert port["management_addresses"] == ["10.1.2.1", "2001:db8::ff"]


def test_numeric_protocol_name(runtime: Muninn) -> None:
    """A wrapped protocol with a numeric suffix is not a new interface."""
    raw = _capture("show_interfaces_accounting").replace("IPV4_UNICAST", "IPv6\n", 1)
    table = runtime.parse("ios-xr", "show interfaces accounting", raw)["interfaces"][GI]
    assert table["IPv6"]["packets_in"] == 19254
    assert table["ARP"]["packets_in"] == 9


def test_ipv6_timer_variants(runtime: Muninn) -> None:
    """Handle single timers and statuses without casting the wrong unit."""
    raw = (
        _capture("show_ipv6_interface")
        .replace("ND DAD is enabled, number of DAD attempts 1", "ND DAD is disabled")
        .replace("160 to 240 seconds", "60 seconds")
        .replace(
            "ND reachable time is 0 milliseconds", "ND reachable time is unspecified"
        )
    )
    entry = runtime.parse("ios-xr", "show ipv6 interface", raw)["vrfs"]["VRF1"][
        "GigabitEthernet0/0/0/1"
    ]
    assert entry["dad"] == "disabled"
    assert entry["advertisement_interval_seconds"] == 60
    assert "reachable_time_ms" not in entry


def test_lldp_unfamiliar_block(runtime: Muninn) -> None:
    """Skip detail fields belonging to an unsupported port block."""
    raw = _capture("show_lldp_interface") + "\nExternal port:\n    Tx: disabled\n"
    interfaces = runtime.parse("ios-xr", "show lldp interface", raw)["interfaces"]
    assert interfaces["GigabitEthernet0/0/0/1"]["tx"] == "enabled"


def test_interleaved_accounting_log(runtime: Muninn) -> None:
    """Syslog timestamps inside a table are not packet counts."""
    raw = _capture("show_interfaces_accounting")
    log = "*Dec 18 10:00:00.000: %SYS-5-CONFIG_I: Configured from console by vty0"
    command = "show interfaces accounting"
    assert runtime.parse(
        "ios-xr", command, raw.replace("  ARP", log + "\n  ARP")
    ) == runtime.parse("ios-xr", command, raw)


def test_lacp_owner_annotations(runtime: Muninn) -> None:
    """A release-specific owner annotation must not lose the whole bundle."""
    raw = _capture("show_lacp", "002").replace(
        "(ICCP Group 13)", "(ICCP Group 13) (standby)"
    )
    bundle = runtime.parse("ios-xr", "show lacp", raw)["bundles"]["Bundle-Ether13"]
    assert bundle["iccp_group"] == 13
    assert (
        bundle["peers"]["10.100.0.13"]["ports"]["TenGigabitEthernet0/1/0/8"][
            "selection"
        ]
        == "Standby"
    )


def test_lldp_timer_status(runtime: Muninn) -> None:
    """Retain nonnumeric timer settings without assigning seconds."""
    raw = _capture("show_lldp").replace("30 seconds", "disabled")
    result = runtime.parse("ios-xr", "show lldp", raw)
    assert "advertisement_interval_seconds" not in result
    assert result["details"] == "LLDP advertisements are sent every disabled"


def test_neighbor_elapsed_age(runtime: Muninn) -> None:
    """Formatted ages are elapsed time strings."""
    raw = _capture("show_ipv6_neighbors_detail").replace("82   fa16", "00:01:22   fa16")
    neighbors = runtime.parse("ios-xr", "show ipv6 neighbors detail", raw)["neighbors"]
    assert neighbors["2001:db8:8548:1::1"][GI]["0/0/CPU0"]["age"] == "00:01:22"


def test_nested_policy_boundary(runtime: Muninn) -> None:
    """Child statistics cannot change either adjacent top-level class."""
    raw = _capture("show_policy-map_interface_TenGigE0_2_0_3")
    command = "show policy-map interface TenGigE0/2/0/3"
    children = (
        "  Policy child-policy Class realtime\n"
        "    Matched : 12/345 6\n"
        "    Queue ID : 101\n"
        "  Policy child-policy Class class-default\n"
        "    Total Dropped : 5/90 1\n"
        "    WRED profile for WRED Curve 1\n"
        "      RED random drops(packets/bytes) : 1/42\n"
    )
    nested = raw.replace("Class class-default", children + "Class class-default", 1)
    result = runtime.parse("ios-xr", command, nested)
    classes = result["interfaces"]["TenGigabitEthernet0/2/0/3"]["output"]["classes"]
    child = classes["cap"].pop("child_policies")["child-policy"]
    assert child["realtime"]["queue_id"] == 101
    assert child["realtime"]["traffic"]["matched"]["packets"] == 12
    curve = child["class-default"]["wred_curves"]["1"]
    assert curve["red_random_drops"] == {"packets": 1, "bytes": 42}
    assert result == runtime.parse("ios-xr", command, raw)


@pytest.mark.parametrize(
    "label", ["Matched", "Queue ID", "High watermark", "Inst-queue-len", "Taildropped"]
)
def test_duplicate_policy_counter(runtime: Muninn, label: str) -> None:
    """Reject a repeated value even when both readings are identical."""
    raw = _capture("show_policy-map_interface_TenGigE0_2_0_3")
    row = next(line for line in raw.splitlines() if line.strip().startswith(label))
    with pytest.raises(ParseError, match="Duplicate policy counter"):
        runtime.parse(
            "ios-xr",
            "show policy-map interface TenGigE0/2/0/3",
            raw.replace(row, row + "\n" + row, 1),
        )


def test_duplicate_curve_counter(runtime: Muninn) -> None:
    """A RED counter can recur across curves, but only once within each curve."""
    raw = _capture("show_policy-map_interface_Bundle-Ether203")
    command = "show policy-map interface Bundle-Ether203"
    runtime.parse("ios-xr", command, raw)
    with pytest.raises(ParseError, match="Duplicate policy counter"):
        runtime.parse("ios-xr", command, raw.replace("WRED Curve 2", "WRED Curve 1", 1))


def test_duplicate_queue_packets(runtime: Muninn) -> None:
    """A second instantaneous packet count must not replace the first."""
    raw = _capture("show_policy-map_interface_Bundle-Ether203")
    row = next(line for line in raw.splitlines() if "Inst-queue-len" in line)
    with pytest.raises(ParseError, match="Duplicate policy counter"):
        runtime.parse(
            "ios-xr",
            "show policy-map interface Bundle-Ether203",
            raw.replace(row, row + "\n    Inst-queue-len (packets) : 7", 1),
        )
