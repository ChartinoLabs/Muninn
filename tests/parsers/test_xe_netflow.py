"""Exercise edge cases by varying captured IOS-XE flow, NBAR, and IP SLA output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "token"),
    [
        ("show_flow_exporter_statistics/001_reasons", "Records added"),
        ("show_flow_interface/002_bidirectional", "traffic(ip)"),
        ("show_flow_record/001_templates", "match ipv4 protocol"),
        ("show_flow_monitor_all/001_monitors", "Inactive Timeout"),
        (
            "show_flow_monitor_eta-mon_cache_format_record/001_timestamps",
            "timestamp abs first",
        ),
        (
            "show_flow_monitor_FLOW-MONITOR-1_cache_format_table/001_no_entries",
            "Flows added",
        ),
        ("show_flow_monitor_m2in1_cache_format_table/001_mac", "19596"),
        ("show_ip_nbar_protocol-discovery_protocol/001_vlan", "115034"),
        ("show_ip_sla_statistics_aggregated/001_operations", "60988531"),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, token: str) -> None:
    """Report the malformed row even if other rows could be parsed."""
    raw = _capture(case).replace(token, "unreadable", 1)
    command = case.split("/")[0].replace("_", " ")
    if command == "show flow monitor all":
        raw = f"R1#{command}\n{raw}"
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, raw)


def test_missing_packet_count(runtime: Muninn) -> None:
    """A multiword placeholder leaves the byte count intact."""
    raw = _capture("show_flow_exporter_statistics/001_reasons").replace(
        "163", "not set"
    )
    result = runtime.parse("iosxe", "show flow exporter statistics", raw)
    packets = result["exporters"]["test"]["packet_send_statistics"]
    assert packets["Reason not given"] == {"bytes": 7820}


def test_pack_versions(runtime: Muninn) -> None:
    """Accept new states and reject duplicate pack versions."""
    raw = _capture("show_ip_nbar_version/001_versions").replace("Inactive", "Pending")
    result = runtime.parse("iosxe", "show ip nbar version", raw)
    assert (
        result["protocol_packs"]["Advanced Protocol Pack"]["42.0"]["state"] == "Pending"
    )
    with pytest.raises(ParseError, match="41.0|42.0"):
        runtime.parse("iosxe", "show ip nbar version", raw.replace("41.0", "42.0"))


def test_single_configuration(runtime: Muninn) -> None:
    """An inactive operation can lack statistics settings and a timeout."""
    raw = _capture("show_ip_sla_configuration/001_operations").split("Distribution")[0]
    raw = raw.replace("Active", "Inactive").replace("5000", "N/A")
    entry = runtime.parse("iosxe", "show ip sla configuration 1", raw)["entries"]["1"]
    assert entry["status_of_entry"] == "Inactive"
    assert "timeout_ms" not in entry and "distribution_statistics" not in entry


def test_multicast_rows(runtime: Muninn) -> None:
    """Retain multiple multicast IDs under one operation and reject repeated IDs."""
    raw = _capture("show_ip_sla_statistics_details/001_operations")
    first = raw.split("IPSLA operation id: 3")[0]
    row = next(line for line in first.splitlines() if "60988531" in line)
    second = next(line for line in raw.splitlines() if "393146530" in line)
    command = "show ip sla statistics 2 details"
    result = runtime.parse("iosxe", command, first.replace(row, row + "\n" + second))
    assert set(result["operations"]["2"]["multicast_stats"]) == {
        "60988531",
        "393146530",
    }
    with pytest.raises(ParseError, match="60988531"):
        runtime.parse("iosxe", command, first.replace(row, row + "\n" + row))


def test_flow_keys(runtime: Muninn) -> None:
    """Keep input interfaces distinct and preserve alignment across blank cells."""
    raw = _capture("show_flow_monitor_ipv4_monitor_in_cache_format_table/001_input")
    row = next(line for line in raw.splitlines() if "Po10" in line)
    command = "show flow monitor ipv4_monitor_in cache format table"
    extra = row.replace("Po10", "Po11").replace("11:22:19.297", " " * 12, 1)
    extra = extra.rstrip("0") + "not set"
    result = runtime.parse("iosxe", command, raw.replace(row, row + "\n" + extra))
    flow = result["flows"]["102.1.1.52"]["101.1.1.52"]["0"]["0"]["61"]
    entries = flow["by_interface_input"]
    assert set(entries) == {"Port-channel10", "Port-channel11"}
    assert "timestamp_abs_first" not in entries["Port-channel11"]
    assert "layer2_long_bytes" not in entries["Port-channel11"]
    assert entries["Port-channel11"]["timestamp_abs_last"] == "11:22:19.297"
    with pytest.raises(ParseError, match="Po10"):
        runtime.parse("iosxe", command, raw.replace(row, row + "\n" + row))


@pytest.mark.parametrize(
    "case",
    [
        "show_flow_monitor/001_monitors",
        "show_flow_monitor_fnf_cache/001_table",
        "show_flow_monitor_vxlan-flow-monitor-v4-in_cache/001_vxlan",
    ],
)
def test_released_monitors(runtime: Muninn, case: str) -> None:
    """Keep accepting preambles and extra rows in the original monitor formats."""
    raw = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    edited = raw.replace("FLow-1:", "FLow-1").replace(
        "TRNS SOURCE PORT:", "Extra: 1\nTRNS SOURCE PORT:"
    )
    edited = edited.replace(
        "Flows added:", "Active timeout (idle secs) -\nFlows added:"
    )
    assert runtime.parse(
        "iosxe", command, "Preamble\n" + edited + "\nExtra line"
    ) == runtime.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    "case",
    [
        "show_flow_interface/002_bidirectional",
        "show_flow_monitor_all/001_monitors",
        "show_flow_record/001_templates",
        "show_ip_nbar_version/001_versions",
        "show_ip_nbar_protocol-pack_active/001_active",
        "show_ip_sla_configuration/001_operations",
        "show_ip_sla_statistics_details/001_operations",
        "show_ip_sla_statistics_aggregated/001_operations",
        "show_flow_exporter_statistics/001_reasons",
        "show_ip_nbar_protocol-discovery_protocol/001_vlan",
    ],
)
def test_session_boundaries(runtime: Muninn, case: str) -> None:
    """Only strip prompts and echoes at the edges of a session."""
    cmd = case.split("/")[0].replace("_", " ")
    raw = _capture(case).strip().removeprefix(cmd).strip()
    session = f"R1# {cmd}\n{raw}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", cmd, session) == runtime.parse("iosxe", cmd, raw)
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse(
            "iosxe", cmd, session.replace("\r\nR1#", "\r\ngarbage row\r\nR1#")
        )


def test_idle_monitor(runtime: Muninn) -> None:
    """Statistics alone do not report a flow table, even with zero occupancy."""
    cmd = "show flow monitor sdwan_flow_monitor statistics"
    raw = _capture("show_flow_monitor_sdwan_flow_monitor_statistics/001_aging")
    raw = raw.replace("12534", "0").replace("11897289", "not set")
    result = runtime.parse("iosxe", cmd, f"R1# {cmd}\n{raw}\nR1#")
    assert result["current_entries"] == 0 and "flows" not in result
    assert "active_timeout_flows" not in result
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", cmd, raw + "\ngarbage row")


def test_adjacent_vrf_records(runtime: Muninn) -> None:
    """A new input VRF starts another record even without a blank separator."""
    raw = _capture("show_flow_monitor_mon_vrf_1_cache_format_record/001_vrf")
    record = raw[raw.index("IP VRF ID INPUT:") :].split("\n\n")[0]
    extra = record.replace("0          (DEFAULT)", "1          (blue)")
    cmd = "show flow monitor mon_vrf_1 cache format record"
    vrfs = runtime.parse("iosxe", cmd, raw.replace(record, record + "\n" + extra))[
        "vrfs"
    ]
    assert (
        vrfs["blue"]["flows"]["192.168.189.254"]
        == vrfs["DEFAULT"]["flows"]["192.168.189.254"]
    )
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", cmd, raw.replace("counter packets", "garbage", 1))


def test_empty_traffic(runtime: Muninn) -> None:
    """A blank state still identifies the traffic type."""
    raw = _capture("show_flow_interface/002_bidirectional").replace("      on", "", 1)
    result = runtime.parse("iosxe", "show flow interface", raw)
    directions = result["interfaces"]["Vlan300"]["monitors"]["FlowMonitor-1"]
    assert directions["Input"] == {"ip": {}}
    assert directions["Output"]["ip"]["state"] == "on"


def test_idle_sampler(runtime: Muninn) -> None:
    """Keep counter positions when the description or users column is empty."""
    raw = _capture("show_sampler_sampler_random/001_random").split("flowmonitorm4")[0]
    cmd = "show sampler sampler_random"
    for desc in ("", "WAN sampling"):
        body = raw.replace("Userdefined", desc)
        row = runtime.parse("iosxe", cmd, f"R1#{cmd}\n{body}\nR1#")["samplers"]["2"]
        assert row["requests"] == 0 and row["type"] == "Random" and "users" not in row
        assert row.get("description") == (desc or None)


def test_discovery_columns(runtime: Muninn) -> None:
    """Preserve a wrapped name and blank counters in opposite directions."""
    raw = _capture("show_ip_nbar_protocol-discovery_protocol/001_vlan")
    name = "long-protocol-name" * 2
    raw = (
        raw.replace("ipv6-icmp", name + "\n" + " " * 9)
        .replace("115034", " " * 6)
        .replace("1005", "")
        .replace("6000", "not set", 1)
    )
    cmd = "show ip nbar protocol-discovery protocol"
    data = runtime.parse("iosxe", cmd, raw)["interfaces"]["Vlan150"]["protocols"][name]
    assert "bit_rate_bps" not in data["input"]
    assert data["input"]["packet_count"] == 1011 and "byte_count" not in data["input"]
    assert (
        data["output"]["byte_count"] == 114458 and "packet_count" not in data["output"]
    )


def test_no_output_totals(runtime: Muninn) -> None:
    """Headerless input totals stay on the input side with no output counters."""
    raw = _capture("show_ip_nbar_protocol-discovery_protocol/003_totals")
    raw = raw.replace(" 0\n", "\n")
    result = runtime.parse("iosxe", "show ip nbar protocol-discovery protocol", raw)
    total = result["interfaces"]["TwoGigabitEthernet1/0/6"]["total"]
    assert total["input"]["packet_count"] == 461 and "output" not in total


def test_missing_measurements(runtime: Muninn) -> None:
    """Missing delays, destinations, and RTTs leave other measurements intact."""
    raw = _capture("show_ip_sla_statistics_details/001_operations")
    raw = raw.replace("3246997/3248457/3248998", " " * 23).replace(
        "2 milliseconds", "-- milliseconds"
    )
    raw = raw.replace("3247/3248/3248                10.50.10.100", "3247/3248/3248")
    ops = runtime.parse("iosxe", "show ip sla statistics details", raw)["operations"]
    first = ops["2"]["multicast_stats"]["60988531"]
    second = ops["3"]["multicast_stats"]["393146530"]
    assert "delay" not in first and first["destination"] == "10.50.10.100"
    assert "destination" not in second and second["delay"] == "3247/3248/3248"
    assert "latest_rtt" not in ops["50"] and "latest_rtt_ms" not in ops["50"]
