"""Regression checks for older IOS-XR tables using edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_XR = Path(__file__).parent / "cisco_iosxr"


@pytest.mark.parametrize(
    "case",
    [
        "admin_show_platform/002_plim",
        "dir/002_bytes",
        "show_cdp/002_v2_off",
        "show_diag_details/008_gnss",
        "show_evpn_evi_detail/002_pbb",
        "show_install_active/002_sdr",
        "show_install_active_summary/002_default_profile",
        "show_install_active_summary/003_boot_image",
        "show_ip_interface_brief/003_without_vrf",
        "show_isis_interface/002_invalid_mtu",
        "show_isis_statistics/003_lan",
        "show_mpls_forwarding/002_segment_routing",
        "show_platform/002_plim",
    ],
)
def test_unknown_row(runtime: Muninn, case: str) -> None:
    """A valid record must not hide another unreadable row."""
    command = case.split("/")[0].replace("_", " ")
    raw = (_XR / case / "input.txt").read_text()
    with pytest.raises(ParseError, match="unreadable data row"):
        runtime.parse("iosxr", command, raw.rstrip() + "\n    unreadable data row\n")


def test_interface_alias(runtime: Muninn) -> None:
    """Read a new state without assuming a default VRF."""
    raw = (_XR / "show_ip_interface_brief/003_without_vrf/input.txt").read_text()
    result = runtime.parse(
        "iosxr", "show ipv4 interface brief", raw.replace("Shutdown", "Dormant")
    )
    entry = result["interfaces"]["MgmtEth0/RSP0/CPU0/1"]
    assert entry["interface_status"] == "Dormant"
    assert entry["protocol_status"] == "Down"
    assert "vrf_name" not in entry


def test_repeated_label(runtime: Muninn) -> None:
    """Reject duplicate labels even when their segment IDs differ."""
    raw = (_XR / "show_mpls_forwarding/002_segment_routing/input.txt").read_text()
    with pytest.raises(ParseError, match="Duplicate 24000"):
        runtime.parse("iosxr", "show mpls forwarding", raw.replace("24001", "24000"))


def test_multicast_membership(runtime: Muninn) -> None:
    """Map only explicit yes and no membership states to booleans."""
    raw = (_XR / "show_isis_interface/002_invalid_mtu/input.txt").read_text()
    command = "show isis interface"
    result = runtime.parse("iosxr", command, raw.replace("Yes", "No", 1))
    entry = result["instances"]["test"]["GigabitEthernet0/0/0/0"]
    assert entry["all_level_1_iss"] is False
    assert entry["all_level_2_iss"] is True
    with pytest.raises(ParseError, match="Maybe"):
        runtime.parse("iosxr", command, raw.replace("Yes", "Maybe", 1))


def test_released_numeric_mtu(runtime: Muninn) -> None:
    """A numeric MTU keeps the released fields even with classic LAN headings."""
    raw = (_XR / "show_isis_interface/002_invalid_mtu/input.txt").read_text()
    result = runtime.parse(
        "iosxr",
        "show isis interface",
        raw.replace("Invalid (MTU invalid or too small)", "1400"),
    )
    interfaces = result["instances"]["test"]
    assert interfaces["tunnel-te105"]["clns_mtu"] == 1400
    assert "address_families" not in interfaces["Loopback0"]


def test_statistics_instances(runtime: Muninn) -> None:
    """Keep timing units and counters local to each instance."""
    root = _XR / "show_isis_statistics"
    raw = (root / "003_lan/input.txt").read_text()
    raw += "\n" + (root / "005_peak_rates/input.txt").read_text()
    instances = runtime.parse("iosxr", "show isis statistics", raw)["instances"]
    assert instances["test"]["average_process"]["hello"]["ns"] == 51163
    assert instances["64512"]["average_process"]["hello"] == {
        "us": 0,
        "rate_per_second": 2,
    }


@pytest.mark.parametrize(
    "case",
    [
        "admin_show_platform/001_basic",
        "show_platform/001_basic",
        "dir/001_basic",
        "show_cdp/001_xrd",
        "show_evpn_evi_detail/001_basic",
        "show_ip_interface_brief/001_mixed_interfaces",
        "show_mpls_forwarding/001_xrd",
    ],
)
def test_released_skips(runtime: Muninn, case: str) -> None:
    """Released layouts still ignore unrelated lines after a table."""
    command = case.split("/")[0].replace("_", " ")
    raw = (_XR / case / "input.txt").read_text()
    expected = runtime.parse("iosxr", command, raw)
    assert runtime.parse("iosxr", command, raw + "\nextra data row") == expected


@pytest.mark.parametrize("command", ["admin show platform", "show platform"])
def test_blank_platform_columns(runtime: Muninn, command: str) -> None:
    """A multiword state stays intact between two blank cells."""
    raw = (_XR / command.replace(" ", "_") / "002_plim/input.txt").read_text()
    raw = raw.replace("N/A", "   ").replace("PWR,NSHUT,MON", "")
    rows = runtime.parse("iosxr", command, raw)
    key = "0/0/CPU0" if command.startswith("admin") else "0/RP0/CPU0"
    assert rows[key] == {"type": "RP(Active)", "state": "IOS XR RUN"}


def test_wrapped_interface_and_blank_states(runtime: Muninn) -> None:
    """Check the column positions even when one state is absent."""
    raw = (_XR / "show_ip_interface_brief/003_without_vrf/input.txt").read_text()
    name = "GigabitEthernet0/0/0/0.123456789"
    raw = raw.replace("Loopback0", name + "\n         ")
    raw = raw.replace("Shutdown              Down", " " * 22 + "Down", 1)
    rows = runtime.parse(
        "iosxr", "show ip interface brief", raw.rstrip().removesuffix("Down")
    )["interfaces"]
    assert rows[name]["protocol_status"] == "Up"
    assert "interface_status" not in rows["MgmtEth0/RSP0/CPU0/1"]
    assert rows["MgmtEth0/RSP0/CPU0/1"]["protocol_status"] == "Down"
    assert "protocol_status" not in rows["MgmtEth0/RSP1/CPU0/1"]


def test_released_vrf_rows(runtime: Muninn) -> None:
    """Preserve a printed VRF and the released handling of repeated names."""
    raw = (_XR / "show_ip_interface_brief/001_mixed_interfaces/input.txt").read_text()
    raw += "\n" + raw.splitlines()[1].replace("default", "-")
    rows = runtime.parse("iosxr", "show ip interface brief", raw)["interfaces"]
    assert rows["GigabitEthernet0/0/1/18"]["vrf_name"] == "-"


@pytest.mark.parametrize(
    ("case", "printed", "replacement", "path"),
    [
        ("dir/002_bytes", "8909", "-", ("files", "start", "size_bytes")),
        ("show_cdp/002_v2_off", "60 seconds", "-- seconds", ("interval",)),
        (
            "show_diag_details/006_port_adapter",
            "141526",
            "-",
            ("modules", "0/0/1", "dev"),
        ),
        (
            "show_evpn_evi_detail/002_pbb",
            "16000",
            "N/A",
            ("evi_entries", "145", "unicast_label"),
        ),
        (
            "show_install_active/002_sdr",
            "disk0:",
            "-",
            ("nodes", "0/RSP0/CPU0", "boot_device"),
        ),
        (
            "show_install_active_summary/003_boot_image",
            "Packages: 1",
            "Packages: -",
            ("package_count",),
        ),
        (
            "show_install_active_summary/003_boot_image",
            "version=6.2.2.14I",
            "version=-",
            ("active_packages", "xrv9k-xr-6.2.2.14I", "version"),
        ),
        (
            "show_mpls_forwarding/002_segment_routing",
            "        0 ",
            "        - ",
            ("segment_routing", "16001", "bytes_switched"),
        ),
    ],
)
def test_placeholders(
    runtime: Muninn, case: str, printed: str, replacement: str, path: tuple[str, ...]
) -> None:
    """A missing value leaves its field absent."""
    command = case.split("/")[0].replace("_", " ")
    raw = (_XR / case / "input.txt").read_text()
    data = runtime.parse("iosxr", command, raw.replace(printed, replacement, 1))
    for parent in path[:-1]:
        data = data[parent]
    assert path[-1] not in data


def test_profile_without_sdrs(runtime: Muninn) -> None:
    """Do not manufacture a default SDR list."""
    raw = (
        _XR / "show_install_active_summary/002_default_profile/input.txt"
    ).read_text()
    raw = raw.replace("  SDRs:\n    Owner\n", "")
    data = runtime.parse("iosxr", "show install active summary", raw)
    assert list(data["default_profile"]) == ["active_packages"]


def test_classic_isis_fields(runtime: Muninn) -> None:
    """Keep the reported side of a pair and reject repeated membership."""
    raw = (_XR / "show_isis_interface/002_invalid_mtu/input.txt").read_text()
    raw = raw.replace("10/10", "-/10").replace("33 ms", "-- ms")
    raw = raw.replace("1/3/10", "1/-/10").replace(
        "Topology:    Enabled", "Topology:    Idle"
    )
    command = "show isis interface"
    entry = runtime.parse("iosxr", command, raw)["instances"]["test"]["Loopback0"]
    assert "level1_lsp_pacing_interval_ms" not in entry
    topo = entry["topologies"]["IPv4 Unicast"]
    assert topo["state"] == "Idle" and "enabled" not in topo
    assert "metric_l1" not in topo and topo["metric_l2"] == 10
    assert topo["mpls_max_label_stack"] == {"PRI": 1, "SRTE": 10}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxr", command, raw.replace("Yes", "Yes\n      All Level-1 ISs: No", 1)
        )


def test_classic_statistics_placeholders(runtime: Muninn) -> None:
    """Preserve timing units and the populated side of a cache counter."""
    raw = (_XR / "show_isis_statistics/003_lan/input.txt").read_text()
    raw = raw.replace("21/118", "N/A/118").replace("66473 ns", "- ns")
    stats = runtime.parse("iosxr", "show isis statistics", raw)["instances"]["test"]
    assert "fast_psnp_cache_hits" not in stats
    assert stats["fast_psnp_cache_tries"] == 118
    assert stats["average_transmit"]["hello"] == {"seconds": 0, "rate_per_second": 15}


def test_segment_routing_empty_next_hop(runtime: Muninn) -> None:
    """A switched byte count cannot fill a blank next hop."""
    raw = (_XR / "show_mpls_forwarding/002_segment_routing/input.txt").read_text()
    raw = raw.replace("10.1.3.1", " " * 8, 1)
    entry = runtime.parse("iosxr", "show mpls forwarding", raw)["segment_routing"][
        "16001"
    ]
    assert "next_hop" not in entry
    assert entry["bytes_switched"] == 0


def test_wrapped_bridge_domain(runtime: Muninn) -> None:
    """The type on the continuation line belongs to the same EVI."""
    raw = (_XR / "show_evpn_evi_detail/003_table_policy/input.txt").read_text()
    domain = "service-provider-bridge-domain-100"
    raw = raw.replace("core1", domain + "\n")
    data = runtime.parse("iosxr", "show evpn evi detail", raw)["evi_entries"]["1"]
    assert (data["bridge_domain"], data["evi_type"]) == (domain, "PBB")
    with pytest.raises(ParseError, match="Maybe"):
        runtime.parse(
            "iosxr", "show evpn evi detail", raw.replace("Label: N", "Label: Maybe")
        )


def test_segment_routing_header(runtime: Muninn) -> None:
    """An unexpected row between the heading and the divider must be visible."""
    raw = (_XR / "show_mpls_forwarding/002_segment_routing/input.txt").read_text()
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse(
            "iosxr",
            "show mpls forwarding",
            raw.replace("------", "unreadable\n------", 1),
        )


@pytest.mark.parametrize(
    ("case", "header"),
    [
        ("show_install_active/001_basic", "Secure Domain Router: Owner"),
        ("show_install_active_summary/001_example", "Active Packages: 1"),
    ],
)
def test_released_install_headers(runtime: Muninn, case: str, header: str) -> None:
    """An extra heading cannot displace recognized node or release data."""
    raw = (_XR / case / "input.txt").read_text()
    command = case.split("/")[0].replace("_", " ")
    expected = runtime.parse("iosxr", command, raw)
    assert runtime.parse("iosxr", command, header + "\n" + raw) == expected
