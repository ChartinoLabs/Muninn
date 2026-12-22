"""Check optional IOS-XR fields using lines from device captures."""

from pathlib import Path

from muninn import Muninn

_ROOT = Path(__file__).parent / "cisco_iosxr"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


def test_isis_missing_continuation(runtime: Muninn) -> None:
    """An adjacency can end before its NSF column wraps."""
    text = _capture("show_isis_adjacency/001_basic").partition("Yes None None")[0]
    level = runtime.parse("ios-xr", "show isis adjacency", text)["instances"]["64512"][
        "2"
    ]
    assert "nsf" not in next(iter(level["PE-C"].values()))


def test_isis_missing_details(runtime: Muninn) -> None:
    """Neighbor rows alone do not report area addresses or topologies."""
    text = _capture("show_isis_neighbors_detail/001_basic").partition("Area Address")[0]
    neighbors = runtime.parse("ios-xr", "show isis neighbors detail", text)[
        "instances"
    ]["64512"]
    entry = next(iter(neighbors["CORE-RTR-01"].values()))
    assert {"area_addresses", "topologies"}.isdisjoint(entry)


def test_lpts_partial_statistics(runtime: Muninn) -> None:
    """Only the printed zero survives when one statistic is available."""
    text = _capture("show_lpts_pifib_hardware_police_location/001_basic")
    lines = [
        line
        for line in text.splitlines()
        if not line.startswith(("Packets accepted", "Run out"))
    ]
    command = "show lpts pifib hardware police location 0/7/CPU0"
    result = runtime.parse("ios-xr", command, "\n".join(lines))
    assert result["statistics"] == {"packets_dropped_by_deleted_entries": 0}


def test_logging_without_buffer(runtime: Muninn) -> None:
    """The console status alone says nothing about buffer contents."""
    text = _capture("show_logging/001_basic").partition("Monitor logging")[0]
    result = runtime.parse("ios-xr", "show logging", text)
    assert result["console_logging_enabled"] is False
    assert "log_entries" not in result
    status = text.partition("Console logging")[0]
    assert "console_logging_enabled" not in runtime.parse(
        "ios-xr", "show logging", status
    )
    assert (
        runtime.parse_with_nulls("ios-xr", "show logging", status)[
            "console_logging_enabled"
        ]
        is None
    )


def test_missing_wrapped_counts(runtime: Muninn) -> None:
    """PBB and VNI counts require the continuation row."""
    text = _capture("show_l2vpn_bridge_domain_brief/001_basic").partition("\n0/0")[0]
    domains = runtime.parse("ios-xr", "show l2vpn bridge-domain brief", text)[
        "bridge_domains"
    ]
    assert {"num_pbbs", "num_pbbs_up", "num_vnis", "num_vnis_up"}.isdisjoint(
        domains["L2VPN_BG_PROD:1010"]
    )


def test_message_counters_only(runtime: Muninn) -> None:
    """Trace and delay sections are independent of collaborator counters."""
    text = _capture("show_l2vpn_forwarding_message_counters/001_basic").partition(
        "Event Trace History"
    )[0]
    command = "show l2vpn forwarding message counters private location 0/0/CPU0"
    assert set(runtime.parse("ios-xr", command, text)) == {"message_counters"}


def test_forwarding_circuits_only(runtime: Muninn) -> None:
    """Count EVPN ports without adding unreported segment collections."""
    text = _capture("show_l2vpn_forwarding_location/001_bridge_ports").partition(
        "EVPN port"
    )[0]
    result = runtime.parse("ios-xr", "show l2vpn forwarding location 0/RP0/CPU0", text)
    assert set(result) == {"acs", "evpn_ports_up"}
    assert result["evpn_ports_up"] == 0


def test_private_domain_counts(runtime: Muninn) -> None:
    """Explicit zero counts identify empty lists even before their headings."""
    text = _capture(
        "show_l2vpn_bridge-domain_bd-name_GRAY_detail_private_no-statistics_location/001_gray"
    )
    command = (
        "show l2vpn bridge-domain bd-name GRAY detail private "
        "no-statistics location 0/RP0/CPU0"
    )
    before = text.partition("  ACs:")[0]
    after = text.partition("List of ACs:")[0]
    domain = runtime.parse("ios-xr", command, before)["bridge_domains"]["WEST:GRAY"]
    assert {"acs", "vfis", "pseudowires"}.isdisjoint(domain)
    counted = runtime.parse("ios-xr", command, after)["bridge_domains"]["WEST:GRAY"]
    assert counted["vfis"] == counted["pseudowires"] == {}


def test_lacp_local_heading(runtime: Muninn) -> None:
    """Only a displayed Local section can report an empty set of local ports."""
    text = _capture("show_lacp/002_iccp_peer_and")
    before, heading, _ = text.partition("Local")
    bundle = runtime.parse("ios-xr", "show lacp", before)["bundles"]["Bundle-Ether13"]
    assert "local" not in bundle
    result = runtime.parse("ios-xr", "show lacp", before + heading)
    assert result["bundles"]["Bundle-Ether13"]["local"] == {}


def test_ipv6_unicast_only(runtime: Muninn) -> None:
    """Unicast rows do not report multicast adjacencies."""
    text = _capture("show_ipv6_neighbors_detail/001_static_dynamic_and").partition(
        "[Mcast"
    )[0]
    assert set(runtime.parse("ios-xr", "show ipv6 neighbors detail", text)) == {
        "neighbors"
    }


def test_ipv6_multicast_only(runtime: Muninn) -> None:
    """A multicast row by itself does not announce a unicast table."""
    text = _capture("show_ipv6_neighbors_detail/001_static_dynamic_and")
    row = next(line for line in text.splitlines() if line.startswith("[Mcast"))
    command = "show ipv6 neighbors detail"
    assert set(runtime.parse("ios-xr", command, row)) == {"multicast_adjacencies"}
    header = text.partition("2001:")[0]
    assert runtime.parse("ios-xr", command, header) == {"neighbors": {}}


def test_xconnect_missing_table(runtime: Muninn) -> None:
    """An AToM section can end before the Like-to-Like heading."""
    text = _capture("show_l2vpn_xconnect_brief/001_local_and_atom_totals")
    command = "show l2vpn xconnect brief"
    sections = runtime.parse("ios-xr", command, text.rpartition("Like-to-Like")[0])[
        "sections"
    ]
    assert "like_to_like" not in sections["AToM"]
