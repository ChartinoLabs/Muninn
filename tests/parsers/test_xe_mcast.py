"""IOS-XE multicast cases derived from the captured CLI output."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str) -> str:
    root = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return (root / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show ip igmp membership", "001_reporters"),
        ("show ip pim interface df", "001_multiple"),
        ("show ip mrib route", "001_lisp"),
        ("show ip mfib count", "001_sources"),
        ("show ipv6 mfib", "001_verbose"),
        ("show ip pim interface detail", "001_neighbors"),
        ("show ip pim tunnel", "001_marked"),
        ("show ip pim bsr-router", "001_candidate_bsr"),
        ("show ip multicast", "001_basic"),
        ("show ip igmp ssm-mapping", "001_disabled"),
        ("show ip mfib summary", "001_default"),
        ("show ip mfib status", "001_running"),
    ],
)
def test_session_boundaries(runtime: Muninn, command: str, case: str) -> None:
    """Ignore the surrounding session text and reject a damaged final row."""
    output = _capture(command, case).strip("\n ")
    expected = runtime.parse("iosxe", command, output)
    if "#show " in output:
        output = output.partition("\n")[2]
    session = f"R1# {command}\n{output}\nR1>".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == expected
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("iosxe", command, output + "\n  damaged row")


def test_new_state_and_placeholder(runtime: Muninn) -> None:
    """Keep unfamiliar states and omit absent values on a down interface."""
    output = _capture("show ip pim interface detail", "002_disabled")
    output = output.replace("mode: sparse", "mode: pending").replace(
        "neighbor count: 0", "neighbor count: N/A"
    )
    output = output.replace("in/out: 0/0", "in/out: 0/N/A")
    output = output.replace("line protocol is down", "line protocol is N/A")
    data = runtime.parse("iosxe", "show ip pim vrf BLUE interface detail", output)
    interface = data["interfaces"]["GigabitEthernet16"]
    assert interface["status"] == "down"
    assert "line_protocol" not in interface
    assert interface["mode"] == "pending"
    assert "neighbor_count" not in interface
    assert interface["hello_packets_in"] == 0
    assert "hello_packets_out" not in interface
    assert "multicast_packets_out" not in interface


def test_duplicate_next_hop(runtime: Muninn) -> None:
    """Keep distinct LISP next hops and reject a repeated one."""
    output = _capture("show ipv6 mfib", "001_verbose")
    command = "show ipv6 mfib vrf vrf1 FF05:1:1::1 2001:192:168:4::10 verbose"
    with pytest.raises(ParseError, match=r"Duplicate.*100\.88\.88\.88"):
        runtime.parse("iosxe", command, output.replace("100.33.33.33", "100.88.88.88"))


def test_missing_group(runtime: Muninn) -> None:
    """Genie ShowIpv6Mfib golden_4_output.txt is a complete empty reply."""
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "iosxe",
            "show ipv6 mfib FF13::17",
            "R1#show ipv6 mfib FF13::17\r\nGroup FF13::17 not found\r\nR1#",
        )
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", "show ipv6 mfib FF13::17", "Group FF13::17 not found\n")


def test_missing_packet_counts(runtime: Muninn) -> None:
    """A slash in a placeholder must not shift the remaining counters."""
    output = _capture("show ipv6 mfib", "002_unscoped")
    output = output.replace("1/0/174/0", "1/N/A/174/0").replace(
        "Pkts: 0/0/1", "Pkts: N/A/0/1"
    )
    data = runtime.parse("iosxe", "show ipv6 mfib FF05::1", output)
    entry = data["groups"]["FF05::1"]["2000::1:1"]
    assert "packets_per_second" not in entry["software"]
    assert entry["software"]["average_packet_size"] == 174
    tunnel = entry["interfaces"]["Tunnel1"]
    assert "hw_packets" not in tunnel
    assert tunnel["ps_packets"] == 1


@pytest.mark.parametrize(
    ("command", "directory", "case"),
    [
        ("show ip pim vrf BLUE tunnel", "show ip pim vrf tunnel", "001_iol"),
        ("show ip mfib", "show ip mfib", "001_cef_adjacency"),
    ],
)
def test_released_output(
    runtime: Muninn, command: str, directory: str, case: str
) -> None:
    """Extra detail previously ignored must not invalidate released output."""
    output = _capture(directory, case)
    result = runtime.parse("iosxe", command, output)
    assert runtime.parse("iosxe", command, output + "\n  unrecognized detail") == result


def test_wrapped_membership_interface(runtime: Muninn) -> None:
    """Read a long interface on the following line without shifting its flags."""
    command = "show ip igmp membership"
    output = _capture(command, "001_reporters").replace(
        "Tw1/0/36", "\n  TenGigabitEthernet1/0/36"
    )
    groups = runtime.parse("iosxe", command, output)["groups"]
    assert groups["225.1.1.1"]["*"]["TenGigabitEthernet1/0/36"]["flags"] == "2A"


def test_blank_membership_cells(runtime: Muninn) -> None:
    """Keep flags and expiration in their original columns."""
    command = "show ip igmp membership"
    output = (
        _capture(command, "001_reporters")
        .replace("02:34", "     ")
        .replace("2LA", "   ")
    )
    groups = runtime.parse("iosxe", command, output)["groups"]
    first = groups["225.1.1.1"]["*"]["TwoGigabitEthernet1/0/36"]
    assert first["flags"] == "2A" and "expires" not in first
    last = groups["224.0.1.40"]["*"]["TwoGigabitEthernet1/0/36"]
    assert last["expires"] == "02:33" and "flags" not in last


@pytest.mark.parametrize(
    "name", ["GigabitEthernet1/12", "TenGigabitEthernet1/1/1\n" + " " * 19]
)
def test_df_columns(runtime: Muninn, name: str) -> None:
    """Handle wrapped and full-width names with blank winner, metric, or uptime."""
    command = "show ip pim interface df"
    output = _capture(command, "001_multiple").replace("Ethernet3/3        ", name)
    output = (
        output.replace("10.4.0.2", " " * 8)
        .replace("409600", " " * 6)
        .replace("00:01:49", "", 1)
    )
    rows = runtime.parse("iosxe", command, output)["interfaces"][name.strip()]
    assert rows["10.10.0.2"] == {"metric": 0, "uptime": "00:03:49"}
    assert "uptime" not in rows["10.10.0.3"]
    assert rows["10.10.0.5"] == {"df_winner": "10.4.0.4", "uptime": "00:01:49"}


@pytest.mark.parametrize("flags", ["", "N/A"])
def test_mrib_blank_flags(runtime: Muninn, flags: str) -> None:
    """Preserve encapsulation details when no flags precede them."""
    command = "show ip mrib route"
    output = _capture(command, "002_vxlan").replace("Flags: A\t", f"Flags: {flags}\t")
    route = runtime.parse("iosxe", command, output)["groups"]["232.1.1.2"]["20.0.0.2"]
    assert route["interfaces"]["Vlan500"] == {
        "detail": "VXLAN Encap/Decap",
        "next_hop": ["0.0.0.0", "1.4.0.0"],
    }


def test_bsr_after_rp(runtime: Muninn) -> None:
    """Keep local BSR details outside the candidate RP section."""
    command = "show ip pim bsr-router"
    output = _capture(command, "002_bootstrap")
    bsr = _capture(command, "001_candidate_bsr")
    data = runtime.parse(
        "iosxe", command, output.rstrip() + "\n" + bsr[bsr.index("This system") :]
    )
    assert data["candidate_bsr_address"] == "10.4.1.1"
    assert data["candidate_rps"]["10.16.2.2"]["priority"] == 10


def test_tunnel_without_source(runtime: Muninn) -> None:
    """Use the tunnel identifier when the source line is absent."""
    command = "show ip pim tunnel"
    output = (
        _capture(command, "001_marked")
        .replace("  Source     : 87.1.1.1\n", "")
        .replace("UP", "idle")
    )
    data = runtime.parse("iosxe", command, output)
    assert data["tunnels"]["4.4.4.4"]["PIM Encap"]["Tunnel0"]["state"] == "idle"


def test_mfib_summary_tables(runtime: Muninn) -> None:
    """Handle a second table with missing summary values."""
    command = "show ip mfib summary"
    output = _capture(command, "001_default")
    second = (
        output.replace("Default", "VRF blue")
        .replace("8/0/0", "8/N/A/0")
        .replace(" Database: epoch 2", "")
    )
    tables = runtime.parse("iosxe", command, output + "\n" + second)["vrfs"]
    assert "non_forwarding" not in tables["blue"]["prefixes"]
    assert "database_epoch" not in tables["blue"]
    assert tables["Default"]["database_epoch"] == 2


def test_mfib_count_tables(runtime: Muninn) -> None:
    """Keep printed totals scoped to their own table."""
    command = "show ip mfib count"
    output = _capture(command, "001_sources")
    second = (
        output.split("Default")[1]
        .replace("30 routes", "-- routes")
        .replace("Packet count: 10012", "Packet count: N/A")
    )
    tables = runtime.parse("iosxe", command, output + "\nVRF blue" + second)["vrfs"]
    assert "routes" not in tables["blue"]
    assert "packet_count" not in tables["blue"]["groups"]["225.1.0.1"]
    assert tables["Default"]["groups"]["225.1.0.1"]["packet_count"] == 10012


def test_idle_process(runtime: Muninn) -> None:
    """Omit missing table counts and process details in an idle family."""
    command = "show ip mfib status"
    output = _capture(command, "001_running")
    idle = (
        output.replace("IPv4", "IPv6")
        .replace("may enable - 3 - pid 737", "idle")
        .replace("1/1/0", "1/N/A/0")
    )
    families = runtime.parse("iosxe", command, output + "\n" + idle)["address_families"]
    assert families["IPv4"]["pid"] == 737
    assert families["IPv6"]["process_status"] == "idle"
    assert "mrib_tables" not in families["IPv6"] and "pid" not in families["IPv6"]


def test_optional_oif_and_rate(runtime: Muninn) -> None:
    """Keep packet counts when OIF counts or the rate are absent."""
    output = (
        _capture("show ipv6 mfib", "001_verbose")
        .replace("OIF-IC count: 0", "OIF-IC count: -")
        .replace("Rate: 0 pps", "")
    )
    data = runtime.parse("iosxe", "show ipv6 mfib", output)
    entry = data["vrfs"]["vrf1"]["FF05:1:1::1"]["2001:192:168:4::10"]
    assert "oif_ic_count" not in entry and entry["oif_a_count"] == 1
    assert "rate_pps" not in entry["interfaces"]["Vlan2001"]


@pytest.mark.parametrize(
    ("command", "case", "label"),
    [
        ("show ipv6 mfib", "003_default", "Inherit A flag,"),
        ("show ip igmp membership", "001_reporters", "Reporter:"),
    ],
)
def test_damaged_legend(runtime: Muninn, command: str, case: str, label: str) -> None:
    """Reject unrelated rows inside a legend."""
    output = _capture(command, case).replace(label, label + "\n  damaged row\n")
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("iosxe", command, output)
