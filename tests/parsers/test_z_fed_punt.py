"""Exercise FED command variants and malformed rows using IOS-XE captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform software fed "
_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    directory = _ROOT / (_PREFIX + command).replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "switch active cpu-interface",
        "switch active punt entries",
        "switch active punt cpuq brief",
        "switch active fnf sw-stats-show",
        "active monitor 0",
        "active sdm feature",
        "switch 1 wdavc flows",
        "switch active punt packet-capture display-filter icmp brief",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Reject an extra data line with the offending text."""
    with pytest.raises(ParseError, match="unreadable data row"):
        runtime.parse(
            "iosxe", _PREFIX + command, _capture(command) + "\nunreadable data row"
        )


def test_duplicate_cause(runtime: Muninn) -> None:
    """Reject an exact repeat even where separate causes can share a label."""
    command = "switch active punt asic-cause brief"
    raw = _capture(command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxe", _PREFIX + command, raw + "\n" + raw.strip().splitlines()[-1]
        )


def test_partial_ptp(runtime: Muninn) -> None:
    """Accept a new port state with no message counters."""
    raw = _capture("active ptp interface Gi1_0_1").split("sync_seq_num")[0]
    raw = raw.replace("MASTER", "LISTENING").replace(
        "port_enabled: TRUE", "port_enabled: FALSE"
    )
    result = runtime.parse(
        "iosxe", _PREFIX + "switch standby ptp interface Gi2/0/4", raw
    )
    port = result["interfaces"]["2a"]
    assert port["state"] == "LISTENING"
    assert port["port_enabled"] is False
    assert "num_sync_messages_transmitted" not in port


def test_failed_attachment(runtime: Muninn) -> None:
    """A failed attachment can omit its ASIC object block."""
    raw = _capture("switch active fnf attach-points-dump").splitlines()[0]
    result = runtime.parse(
        "iosxe",
        _PREFIX + "standby fnf attach-points-dump",
        raw.replace("SUCCESS", "FAIL"),
    )
    point = result["attach_points"]["1465773614"]
    assert point["status"] == "FAIL"
    assert "asics" not in point


def test_counter_placeholder(runtime: Muninn) -> None:
    """Retain neighboring counters and keep numeric queue IDs distinct from brief."""
    raw = _capture("switch active punt cpuq brief").replace("6295", "not set", 1)
    result = runtime.parse("iosxe", _PREFIX + "standby punt cpuq brief", raw)
    assert "rx_cur" not in result["queues"]["1"]
    assert result["queues"]["1"]["rx_delta"] == 6295
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + "1 punt cpuq brief", raw)


@pytest.mark.parametrize(
    "reply",
    [
        "No flow entries found for ASIC 0\n",
        "Internal Flow Monitors for AVC - Monitor ID: 5764607523034234881, ASIC: 0\n\n"
        "Range: 0 to 10 (start_index: 0, num_flows: 10)\n\n"
        "==================================================\n\n"
        "No flow entries found for ASIC 0",
    ],
)
def test_empty_flow_table(runtime: Muninn, reply: str) -> None:
    """Both captured empty cache replies report no data."""
    command = (
        _PREFIX + "switch 2 fnf flow-table mon-id 5764607523034234881 "
        "asic 0 start-index 0 num-flows 10"
    )
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, reply)
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"Switch#{command}\r\n{reply}\r\nSwitch#")


_FLOW_TABLE = (
    "switch 2 fnf flow-table mon-id 5764607523034234882 asic 0 start-index 0 "
    "num-flows 100"
)
_FLOW_RECORD = "switch 2 fnf flow-record asic 0 start-index 0 num-flows 11"
_DROP = "switch active drop packet-capture interfaces-stats"


@pytest.mark.parametrize(
    ("command", "old", "path"),
    [
        ("switch active cpu-interface", "15579", "queues.Routing Protocol.retrieved"),
        ("switch active punt cpuq brief", "6295", "queues.1.rx_cur"),
        ("switch active punt entries", "1931", "sources.TRAP.GLEAN-SUBNET.5.cir_hw"),
        (
            "switch active punt asic-cause brief",
            "745",
            "sources.INMIR.DHCP MIRROR.0.rx_cur",
        ),
        ("switch active inject ios-cause brief", "5458", "causes.1.received"),
        (
            "switch active drop packet-capture statistics",
            "1659",
            "traps.225.dropped_packets",
        ),
        (_DROP, "0x54B", "interfaces.HundredGigabitEthernet1/0/3.if_id"),
        ("switch standby sdm feature", "65536", "features.MAC entry.0.0.reserved"),
        (_FLOW_TABLE, "33024", "flows.136.dst_port"),
        ("switch active fnf monitor-rules asic 0", "0x0000", "vectors.0.vector_map"),
        ("switch 2 punt acl statistics", "v4 TCP MSS Adjust", "asics.0.0x5CB.name"),
        ("switch 1 wdavc flows", "60 ", "flows.1.timeout_seconds"),
        ("active ptp domain", "enabled", "domains.0.profile_state"),
        (
            "switch active fnf attach-points-dump",
            "Po4",
            "attach_points.1465773614.interface",
        ),
    ],
)
def test_blank_column(runtime: Muninn, command: str, old: str, path: str) -> None:
    """A missing value leaves its neighbors intact."""
    raw = _capture(command)
    expected = runtime.parse("iosxe", _PREFIX + command, raw)
    entry = expected
    *parents, field = path.split(".")
    for key in parents:
        entry = entry[int(key)] if isinstance(entry, list) else entry[key]
    del entry[field]
    assert (
        runtime.parse("iosxe", _PREFIX + command, raw.replace(old, " " * len(old), 1))
        == expected
    )


@pytest.mark.parametrize("separator", ["", "\n"])
def test_long_drop_interface(runtime: Muninn, separator: str) -> None:
    """An interface can fill its column or wrap above its ID without a count."""
    raw = _capture(_DROP)
    name = "HundredGigabitEthernet1/0/123.123456789"
    raw = raw.replace(raw.splitlines()[2], name + separator + "0x54B")
    interfaces = runtime.parse("iosxe", _PREFIX + _DROP, raw)["interfaces"]
    assert interfaces[name] == {"if_id": "0x54B"}


def test_wrapped_monitor(runtime: Muninn) -> None:
    """Keep wrapped RX members separate from TX and subsequent sessions."""
    command = "switch active monitor 0"
    raw = _capture(command)
    wrapped = raw.replace(" GigabitEthernet1/0/3", "\n    GigabitEthernet1/0/3")
    assert runtime.parse("iosxe", _PREFIX + command, wrapped) == runtime.parse(
        "iosxe", _PREFIX + command, raw
    )


def test_missing_wdavc_counts(runtime: Muninn) -> None:
    """A placeholder may occupy the entire paired timeout column."""
    command = "switch 1 wdavc flows"
    raw = (
        _capture(command).replace("CurrFlows=1", "CurrFlows=-").replace("60   SW", "--")
    )
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    assert "current_flows" not in result
    flow = result["flows"]["1"]
    assert "timeout_seconds" not in flow and "timeout_hl" not in flow
    assert flow["app_name"] == "dhcp"


def test_missing_flow_counters(runtime: Muninn) -> None:
    """Preserve adjacent hex values and handle the captured short echo at a prompt."""
    raw = "Switch#" + _capture(_FLOW_RECORD).replace("0x0000000003c515d5", "--", 1)
    raw = "\n".join(
        line for line in raw.splitlines() if not line.startswith("FirstSeen")
    )
    record = runtime.parse("iosxe", _PREFIX + _FLOW_RECORD, raw)["records"]["8256"]
    assert "packet_count" not in record and "first_seen" not in record
    assert record["l2_byte_count"] == "0x00000001e28aea80"


def test_fnf_placeholders(runtime: Muninn) -> None:
    """Units and hex masks can remain in a row with an unavailable value."""
    command = "switch active fnf sw-stats-show"
    raw = _capture(command).replace("500 millisec", "-- millisec", 1)
    stats = runtime.parse("iosxe", _PREFIX + command, raw)["statistics"]
    assert stats["flow_learning_timeout"] == {"number": 2}
    command = "switch active fnf monitor-rules asic 0"
    raw = _capture(command).replace("0x0000", "-", 1)
    vectors = runtime.parse("iosxe", _PREFIX + command, raw)["vectors"]
    assert vectors["0"] == {"match_any": "0", "value_map": "0x0000"}


def test_optional_monitor_records(runtime: Muninn) -> None:
    """A monitor can lack the record table or have a blank size."""
    command = "switch active fnf monitors-dump"
    raw = _capture(command)
    handle = "140506515291976"
    blank = raw.replace("|    4 |", "|      |", 1)
    monitor = runtime.parse("iosxe", _PREFIX + command, blank)["monitors"][handle]
    assert "size" not in monitor["records"]["1"]
    partial = raw.split("Record |")[0] + raw.strip().splitlines()[-1]
    monitor = runtime.parse("iosxe", _PREFIX + command, partial)["monitors"][handle]
    assert "records" not in monitor


def test_idle_stile(runtime: Muninn) -> None:
    """Read the queue state even without the counter block."""
    command = "switch 1 wdavc function wdavc_stile_cp_show_info_ui"
    raw = _capture(command).split("Counters:")[0].replace("STATE_UP", "STATE_IDLE")
    info = runtime.parse("iosxe", _PREFIX + command, raw)
    assert info["requests_queue_state"].endswith("IDLE")
    assert "counters" not in info


def test_optional_packet_fields(runtime: Muninn) -> None:
    """Keep the packet payload when UDP and Doppler details are absent."""
    command = "active inject packet-capture detailed"
    raw = (
        _capture(command)
        .split("Doppler Frame Descriptor")[0]
        .replace("128 bytes", "-- bytes")
    )
    raw = "\n".join(line for line in raw.splitlines() if "udp   hdr" not in line)
    packet = runtime.parse("iosxe", _PREFIX + command, raw)["packets"]["1"]
    assert packet["packet_data_hex"][0] == "3C5731046A003C57"
    assert not {"udp", "descriptor_hex", "packet_data_length_bytes"}.intersection(
        packet
    )


def test_missing_punt_headers(runtime: Muninn) -> None:
    """Allow a blank physical interface name and absent forwarding headers."""
    command = "switch active punt packet-capture display-filter icmp brief"
    raw = _capture(command).replace("phy: Vlan100", "phy: ")
    raw = "\n".join(
        line for line in raw.splitlines() if not line.startswith(("CE ", "meta "))
    )
    packet = runtime.parse("iosxe", _PREFIX + command, raw)["packets"]["41"]
    assert "phy" not in packet["interface"]
    assert packet["interface"]["phy_if_id"] == "0x00000624"
    assert "ce" not in packet and "meta" not in packet


def test_missing_trailing_counts(runtime: Muninn) -> None:
    """Omit blank hit and byte counts without dropping the object or callsite."""
    command = "switch 2 punt acl statistics"
    raw = _capture(command).replace("0x5CB                            0", "0x5CB")
    asics = runtime.parse("iosxe", _PREFIX + command, raw)["asics"]
    assert "packet_hits" not in asics["0"]["0x5CB"]
    command = "show platform software memory database fed switch active callsite"
    directory = _ROOT / command.replace(" ", "_")
    raw = next(directory.glob("001_*/input.txt")).read_text().replace("5616", "", 1)
    db = runtime.parse("iosxe", command, raw)["databases"]["BP_OPER_DB"]
    assert db["AEB80E49BA63C001"] == {"calls": 41}


@pytest.mark.parametrize(
    ("command", "original", "name"),
    [
        (
            "switch active cpu-interface",
            "Routing Protocol           ",
            "Routing Protocol Queue Full",
        ),
        (
            "switch active punt cpuq brief",
            "CPU_Q_L2_CONTROL                ",
            "CPU_Q_L2_CONTROL_BROADCAST_NAMED",
        ),
    ],
)
def test_full_queue_name(
    runtime: Muninn, command: str, original: str, name: str
) -> None:
    """Separate a full queue name from the counter touching it."""
    raw = _capture(command)
    assert runtime.parse(
        "iosxe", _PREFIX + command, raw.replace(original, name)
    ) == runtime.parse("iosxe", _PREFIX + command, raw.replace(original, name + " "))


def test_attachment_placeholders(runtime: Muninn) -> None:
    """Omit unavailable attachment settings and keep reported slot data."""
    command = "switch active fnf attach-points-dump"
    directory = _ROOT / (_PREFIX + command).replace(" ", "_")
    raw = (directory / "002_monitors/input.txt").read_text()
    raw = (
        raw.replace("0x60", "-")
        .replace("Tw1/0/3", "-")
        .replace("features0(0)", "features0(-)")
    )
    point = runtime.parse("iosxe", _PREFIX + command, raw)["attach_points"][
        "0x7dd668026d68"
    ]
    assert "iif" not in point and "interface" not in point
    assert "features" not in point["monitors"]["0"]


def test_one_direction(runtime: Muninn) -> None:
    """A session with only an RX list need not include a TX label."""
    raw = _capture("active monitor 0").replace(" TX: TwentyFiveGigE2/0/33", "")
    session = runtime.parse("iosxe", _PREFIX + "active monitor 0", raw)["sessions"]["0"]
    assert session["source_ports_rx"] == ["TwentyFiveGigE2/0/33"]
    assert "source_ports_tx" not in session


def test_no_initialization_total(runtime: Muninn) -> None:
    """Keep repeated functions if there is no printed total."""
    command = "switch active statistics init"
    raw = _capture(command).split("Total Functions")[0]
    result = runtime.parse("iosxe", _PREFIX + command, raw)
    assert result["initialization_time_us"]["EFP"] == [18, 16]
    assert "total_functions_us" not in result
