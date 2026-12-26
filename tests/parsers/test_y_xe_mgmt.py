"""Exercise management command variants with edits to real IOS-XE captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "directory"),
    [
        ("acm log", "acm_log"),
        ("show interface Po1 counters", "show_interface_Po1_counters"),
        ("show subsys name ipv6fib", "show_subsys_name_ipv6fib"),
        ("acm replace flash:day1 diff", "acm_replace_flash_day1_diff"),
        ("show sdwan bfd sessions table", "show_sdwan_bfd_sessions_table"),
        ("show license tech support", "show_license_tech_support"),
        ("show logging process smd reverse", "show_logging_process_smd_reverse"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, directory: str) -> None:
    """Reject an unreadable row even after a complete table."""
    output = _capture(directory) + "\nunreadable row here"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, output)


def test_duplicate_log_number(runtime: Muninn) -> None:
    """An exact duplicate serial number must not erase the first entry."""
    output = _capture("acm_log")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", "acm log", output + "\n" + output.splitlines()[-1])


def test_partial_circuit(runtime: Muninn) -> None:
    """A down circuit can lack both settings and traffic counters."""
    output = _capture("show_x25_vc").split("Started")[0].replace("D1", "down")
    result = runtime.parse("iosxe", "show x25 vc", output)
    assert result["interfaces"]["Serial0/3/1"]["1024"] == {
        "type": "SVC",
        "state": "down",
    }


@pytest.mark.parametrize(
    ("operation", "directory"),
    [("merge", "acm_merge_tftp_day3"), ("replace", "acm_replace_flash_day11")],
)
def test_unproven_timeout(runtime: Muninn, operation: str, directory: str) -> None:
    """A stage report alone cannot establish the timeout form."""
    output = _capture(directory)
    command = f"acm {operation} flash:test.cfg"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " timeout 60", output)


def test_optional_reports(runtime: Muninn) -> None:
    """An unavailable report pair leaves the current measurement intact."""
    output = _capture("show_license_tech_support")
    rows = [line for line in output.splitlines() if "Current Report:" not in line]
    result = runtime.parse("iosxe", "show license tech support", "\n".join(rows))
    measurement = result["license_usage"]["1"]["entitlement"]
    assert set(measurement) == {"interval", "current_value"}


def test_repeated_trust_row(runtime: Muninn) -> None:
    """Only supervisors sharing a serial can repeat a trust row."""
    output = _capture("show_license_tech_support")
    row = next(line for line in output.splitlines() if line.startswith("P:"))
    with pytest.raises(ParseError, match="Duplicate trust"):
        runtime.parse(
            "iosxe", "show license tech support", output.replace(row, f"{row}\n{row}")
        )


def test_unknown_session_state(runtime: Muninn) -> None:
    """Keep an unfamiliar state when uptime and counters are unavailable."""
    output = _capture("show_sdwan_bfd_sessions_table")
    output = output.replace(
        "up     7           1000      0:00:42:15", "waiting   --           -      NA"
    )
    sessions = runtime.parse("iosxe", "show sdwan bfd sessions table", output)[
        "sessions"
    ]
    session = sessions["10.10.1.11"]["mpls"]["mpls"]
    assert session["state"] == "waiting"
    assert session["transitions"] == 0
    assert session.keys().isdisjoint({"uptime", "detect_multiplier", "tx_interval"})


@pytest.mark.parametrize(
    ("directory", "singular", "plural"),
    [
        (
            "show_interface_Po20_counters",
            "show interface Po20 counters",
            "show interfaces Po20 counters",
        ),
        (
            "show_interface_transceiver",
            "show interface transceiver",
            "show interfaces transceiver",
        ),
    ],
)
def test_released_framing(
    runtime: Muninn, directory: str, singular: str, plural: str
) -> None:
    """Legacy tables tolerate unrelated lines between data and the prompt."""
    output = _capture(directory).removesuffix("R3#\n")
    expected = runtime.parse("iosxe", plural, output)
    for cmd in (singular, plural):
        assert runtime.parse("iosxe", cmd, output + "\nend of report\nSW#") == expected


def test_optical_columns(runtime: Muninn) -> None:
    """A blank transmit value must not shift receive power under bias current."""
    output = _capture("../ios/show_interface_transceiver").replace("-2.2", "    ", 1)
    result = runtime.parse("iosxe", "show interface transceiver", output)
    assert result["interfaces"]["TenGigabitEthernet1/49"] == {
        "temperature": 23.1,
        "voltage": 3.29,
        "rx_power": -3.0,
    }
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxe",
            "show interface transceiver",
            output + "\n" + output.splitlines()[-1],
        )


def test_missing_acm_fields(runtime: Muninn) -> None:
    """Optional timing, CLI counts and targets may be absent independently."""
    raw = _capture("acm_configlet_status").replace(
        "Count           : 5", "Count           : --"
    )
    assert (
        "cli_count"
        not in runtime.parse("iosxe", "acm configlet status", raw)["configlets"][
            "metatest"
        ]
    )
    raw = _capture("acm_log").replace("checkpoint1", "")
    assert "target_config" not in runtime.parse("iosxe", "acm log", raw)["events"]["1"]
    raw = (
        _capture("acm_merge_flash_meta-new_validate")
        .split("Failed reason:")[0]
        .replace("3915 msec", "N/A")
    )
    stage = runtime.parse("iosxe", "acm merge flash:meta-new validate", raw)[
        "validation"
    ]
    assert stage == {"status": "Fail", "failed_command": "enrollment pkcs12"}


def test_config_indentation(runtime: Muninn) -> None:
    """Preserve indentation in the detailed log and reject text after end."""
    raw = _capture("acm_log_3").replace("end\n", "  description Test\nend\n")
    assert (
        "  description Test" in runtime.parse("iosxe", "acm log 3", raw)["net_config"]
    )
    raw = next(
        (_ROOT / "acm_replace_flash_day1_diff").glob("002*/input.txt")
    ).read_text()
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", "acm replace flash:day1 diff", raw + "\nbad row")


def test_framed_empty_replies(runtime: Muninn) -> None:
    """A closing prompt must not turn an empty reply into a parse failure."""
    raw = _capture("show_alignment").splitlines()
    body = raw[0] + "\r\nNo alignment data recorded\r\n" + raw[-1] + "\r\nRouter#"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", "show alignment", body)
    cmd = "acm merge flash:meta-new validate"
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "iosxe",
            cmd,
            f"Router#{cmd}\r\nValidation on platform not supported\r\nRouter#",
        )


def test_blank_session_columns(runtime: Muninn) -> None:
    """A missing uptime or final result keeps the other columns aligned."""
    raw = _capture("show_sdwan_bfd_sessions_table").replace("0:00:42:15", " " * 10, 1)
    result = runtime.parse("iosxe", "show sdwan bfd sessions table", raw)
    session = result["sessions"]["10.10.1.11"]["mpls"]["mpls"]
    assert session["transitions"] == 0 and "uptime" not in session
    command = "show access-session event-logging mac 001b.0c18.918d"
    raw = (
        _capture(command.replace(" ", "_"))
        .replace("196", "--")
        .replace("EV_PASS", "", 1)
    )
    result = runtime.parse("iosxe", command, raw)
    assert "count" not in result and "result" not in result["events"][0]


def test_tracking_and_flow_columns(runtime: Muninn) -> None:
    """A missing timeout, source, or port leaves later values in place."""
    raw = _capture("show_ip_device_tracking_all").replace(
        "Probe Count = 3", "Probe Count = -"
    )
    raw = raw.replace("30              ACTIVE   ARP", "                Idle", 1)
    raw = raw.replace("1/0/1   30", "1/0/1\n   30", 1)
    result = runtime.parse("iosxe", "show ip device tracking all", raw)
    assert "probe_count" not in result
    assert result["clients"]["1"]["192.168.1.104"]["8c12.9011.00e2"] == {
        "interface": "GigabitEthernet1/0/9",
        "state": "Idle",
    }
    raw = _capture("show_ip_flow_toptalkers").replace("07C1   414", "       414")
    flow = runtime.parse("iosxe", "show ip flow toptalkers", raw)["flows"][0]
    assert flow["packets"] == 414 and "destination_port" not in flow


def test_unavailable_vdsl(runtime: Muninn) -> None:
    """Directional readings and remote identity blocks may be missing."""
    raw = (
        _capture("test_vdsl_option_0_1")
        .replace("65535", "--")
        .replace("Version CO:  CPE: 1_62_8463 MT5311", "")
    )
    port = runtime.parse("iosxe", "test vdsl option 0 1", raw)["ports"]["0"]
    assert (
        "version" not in port
        and "line_attn_up" not in port
        and port["line_attn_down"] == 13
    )
    raw = (
        _capture("test_vdsl_rawcli_basic_show_summary_1")
        .replace("60014/90287", "--/90287")
        .replace("53438/3356", "-")
    )
    link = runtime.parse("iosxe", 'test vdsl rawcli "basic show summary 1"', raw)
    assert link["rate_ds"] == 90287 and link.keys().isdisjoint(
        {"tx_pkts", "rx_pkts", "rate_us"}
    )


def test_partial_statistics(runtime: Muninn) -> None:
    """Omit missing measurements without dropping the surrounding row."""
    raw = (
        _capture("show_alignment")
        .replace("Reads 6", "Reads -")
        .replace("   3 ", "   -- ")
    )
    result = runtime.parse("iosxe", "show alignment", raw)
    assert "reads" not in result and "count" not in result["corrections"]["60EF3765"]
    raw = (
        _capture("show_parser_statistics")
        .replace("112", "N/A", 1)
        .split("Parser last bootup")[0]
    )
    result = runtime.parse("iosxe", "show parser statistics", raw)
    assert (
        "bootup_hits" not in result and "time_ms" not in result["slowest_commands"][0]
    )
    raw = _capture("show_x25_vc").replace("ACK: 4", "ACK: -").replace("80/80", "N/A/80")
    vc = runtime.parse("iosxe", "show x25 vc", raw)["interfaces"]["Serial0/3/1"]["1024"]
    assert "ack" not in vc and vc["packets"] == {"output": 80}


def test_sparse_consistency_checks(runtime: Muninn) -> None:
    """Keep per-switch counters when only one switch reports a value."""
    raw = _capture("show_consistency-checker_run-id_2610").replace("72", "--")
    raw += "\nSwitch: 2 Process: FED" + raw.split("Switch: 1 Process: FED")[1].replace(
        "0/  0/", "-/  7/"
    )
    result = runtime.parse("iosxe", "show consistency-checker run-id 2610", raw)
    assert "entries" not in result["processes"]["IOSD"]["l2m_vlan"]
    assert result["switches"]["1"]["FED"]["l2m_vlan"]["actual"] == 0
    check = result["switches"]["2"]["FED"]["l2m_vlan"]
    assert "actual" not in check and check["inherited"] == 7


def test_partial_licensing(runtime: Muninn) -> None:
    """A numeric name stays text and unavailable totals leave other counts intact."""
    raw = _capture("show_license_tech_support")
    raw = raw.replace("License: network-advantage", "License: 0001")
    raw = raw.replace("Current Value: 4", "Current Value: -")
    raw = raw.replace("Total=0, Success=0", "Total=--, Success=0")
    raw = raw.replace("Total: 707", "Total: N/A")
    result = runtime.parse("iosxe", "show license tech support", raw)
    handle = result["license_usage"]["1"]
    assert handle["license"] == "0001" and "current_value" not in handle["entitlement"]
    assert "total" not in result["communication_statistics"]["Trust Establishment"]
    assert "total" not in result["usage_report_summary"]
    assert result["usage_report_summary"]["purged"] == 390


@pytest.mark.parametrize(
    ("before", "extra"),
    [
        ("INSTALLED on Mar 13 21:32:51 2024 UTC", " Valid on Jan 10\nValid on Jan 11"),
        ("Reports on disk: 0", "\nTrust Code Installed: Jan 20"),
        ("connect_info.additional:", "\nconnect_info.additional: data"),
    ],
)
def test_duplicate_licensing_fields(runtime: Muninn, before: str, extra: str) -> None:
    """A second report field cannot overwrite an earlier field."""
    raw = _capture("show_license_tech_support").replace(before, before + extra, 1)
    with pytest.raises(ParseError, match="Duplicate|Repeated"):
        runtime.parse("iosxe", "show license tech support", raw)


def test_decoder_columns(runtime: Muninn) -> None:
    """Unavailable trace counts do not move values into adjacent counters."""
    raw = _capture("show_logging_process_smd_reverse").replace(
        "99698 / 0 /", "N/A / 0 /"
    )
    raw = raw.replace("10 minutes", "-- minutes").replace(
        "Unique Streams .. 1", "Unique Streams .. -"
    )
    result = runtime.parse("iosxe", "show logging process smd reverse", raw)
    assert "minutes" not in result["window"]
    decoder = result["decoder"]
    assert "unique_streams" not in decoder and "Skipped" not in decoder["counters"]
    assert decoder["counters"]["Rendered"] == 0


def test_chassis_location(runtime: Muninn) -> None:
    """Conflicting slots on the same chassis cannot overwrite each other."""
    command = "show logging process ios module pki level notice"
    raw = _capture(command.replace(" ", "_"))
    row = next(line for line in raw.splitlines() if "rp slot:" in line)
    with pytest.raises(ParseError, match="Duplicate chassis"):
        runtime.parse(
            "iosxe",
            command,
            raw.replace(row, row + "\n" + row.replace("slot: 0", "slot: 1")),
        )


def test_optional_report_sections(runtime: Muninn) -> None:
    """Do not invent absent sections or placeholder header types."""
    raw = _capture("show_debug").replace("IOSXE Packet Tracing Configs:", "")
    assert "packet_tracing_configs" not in runtime.parse("iosxe", "show debug", raw)
    command = "show capability feature monitor erspan-source"
    raw = _capture(command.replace(" ", "_")).replace("II and III", "N/A")
    assert "header_types" not in runtime.parse("iosxe", command, raw)
    raw = _capture("show_alert_counters").split("Recommendation:")[0]
    alerts = runtime.parse("iosxe", "show alert counters", raw)["interfaces"]
    alert = alerts["FastEthernet1/1"]["ALERT-5-STP_BLOCK"]["2020 04 28 19 12 03"]
    assert "recommendation" not in alert


def test_missing_middle_cells(runtime: Muninn) -> None:
    """Keep the destination, message, state, and source columns distinct."""
    cmd = "show access-session event-logging mac 001b.0c18.918d"
    raw = _capture(cmd.replace(" ", "_")).replace(
        "RCL           EV_SESSION_START", " " * 14 + "EV_SESSION_START"
    )
    event = runtime.parse("iosxe", cmd, raw)["events"][0]
    assert "destination" not in event
    assert (event["message_type"], event["result"]) == ("EV_SESSION_START", "EV_PASS")
    raw = _capture("show_ip_device_tracking_all").replace("ACTIVE", " " * 6, 1)
    clients = runtime.parse("iosxe", "show ip device tracking all", raw)["clients"]
    client = clients["1"]["192.168.1.104"]["8c12.9011.00e2"]
    assert "state" not in client and client["source"] == "ARP"


def test_wide_policy_tag(runtime: Muninn) -> None:
    """Keep the entire tag name even when the description is blank."""
    name = "Office_" * 6
    raw = _capture("show_wireless_tag_policy_summary")
    raw = raw.replace("PT_VIP ", name + " ", 1).replace("PT_Mgmt", name + "2")
    tags = runtime.parse("iosxe", "show wireless tag policy summary", raw)[
        "policy_tags"
    ]
    assert tags[name] == {"description": "PT_VIP"}
    assert tags[name + "2"] == {}


def test_pending_size(runtime: Muninn) -> None:
    """Keep the event log size under one key during calculation."""
    raw = _capture("show_license_tech_support").replace("3489 KB", "CALCULATING")
    result = runtime.parse("iosxe", "show license tech support", raw)
    assert result["other_info"]["event_log_current_size_kb"] == "CALCULATING"
