"""Exercise IOS-XE platform software variants using edits to real captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str, case: str = "001") -> str:
    directory = (
        Path(__file__).parent / "iosxe" / command.replace(" ", "_").replace("/", "_")
    )
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("suffix", "marker"),
    [
        ("cpm switch active b0 counters punt-inject", "SVL IPC"),
        ("cpm switch active b0 packets ipc tx", "7103 00c0"),
        ("ess fp active drl", "0x004204de00000089"),
        ("firewall fp active pairs", "z1-z2"),
        ("firewall fp active vrf-pmap-binding", "green"),
        ("firewall fp active zones", "Obj-id"),
        ("distributed-ipsec tunnel-info", "C9300X"),
        ("cpu alloc", "Control plane"),
        ("evpn fp active encap-oce index 1 detail", "Output UIDB"),
        ("ess fp active l4r", "3001::1"),
        ("firewall fp active parameter-maps", "HSL Mode"),
        ("ilpower port Gi1/0/14", "Timer:"),
        ("infrastructure punt", "Bad version"),
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str, marker: str) -> None:
    """Unexpected data inside a recognized section must identify the bad row."""
    command = "show platform software " + suffix
    rows = _capture(command).splitlines()
    rows[next(i for i, row in enumerate(rows) if marker in row)] = "unreadable"
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", command, "\n".join(rows))


def test_duplicate_evsi(runtime: Muninn) -> None:
    """An EVSI cannot occur twice within one segment."""
    command = "show platform software ess fp active l4r"
    output = _capture(command).replace("4325630", "4325629")
    with pytest.raises(ParseError, match="4325629"):
        runtime.parse("iosxe", command, output)


def test_partial_subscriber(runtime: Muninn) -> None:
    """A missing handle and a new AOM state leave the server port intact."""
    command = "show platform software ess fp active l4r"
    output = _capture(command).replace("37          created", "--          down")
    result = runtime.parse("iosxe", command, output)
    record = result["segments"]["0x004200fc00000018"]["4325629"]
    assert record["aom_state"] == "down"
    assert record["srv_port"] == 80
    assert "qfp_hdl" not in record


def test_duplicate_timing_slot(runtime: Muninn) -> None:
    """Do not overwrite a timestamp in the same traffic direction."""
    command = "show platform software cpm switch active bp active counters punt-inject"
    output = _capture(command).replace("[1]", "[0]", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output)


def test_packet_limits_by_scope(runtime: Muninn) -> None:
    """A global limit does not replace the map's own packet limit."""
    command = "show platform software firewall rp active parameter-maps"
    label = "Global Number of Simultaneous Packet per Session :"
    output = _capture(command).replace(label, label + " 7", 1)
    maps = runtime.parse("iosxe", command, output)["parameter_maps"]
    assert maps["global"]["simultaneous_packets_per_session"] == 0
    assert maps["global"]["global_limits"]["simultaneous_packets_per_session"] == 7
    assert "simultaneous_packets_per_session" not in maps["log_param"]["global_limits"]


def test_counter_placeholders(runtime: Muninn) -> None:
    """A placeholder leaves other columns and timestamp slots in place."""
    command = "show platform software cpm switch active bp active counters punt-inject"
    output = _capture(command).replace("975", "N/A", 1)
    output = output.replace("May 27 08:09:30.768", "unknown", 1)
    result = runtime.parse("iosxe", command.replace("active", "standby"), output)
    assert result["traffic_types"]["SVL CTRL"]["packets"] == {"punt": 975}
    timestamps = result["timing"]["IPC"]["RX"]["timestamps"]
    assert "3" not in timestamps
    assert timestamps["4"] == "May 27 08:09:30.868"


def test_injection_alias_compatibility(runtime: Muninn) -> None:
    """Both spellings keep the released parser's tolerance of extra rows."""
    command = "show platform software infrastructure inject"
    original = _capture(command)
    legacy = command.replace("infrastructure", "infractructure")
    expected = runtime.parse("iosxe", legacy, original)
    output = original.replace("0 sent", "9 new counter\n 0 sent")
    for spelling in (command, legacy):
        assert runtime.parse("iosxe", spelling, output) == expected


def test_fastpath_spelling(runtime: Muninn) -> None:
    """Only the requested dotted command aliases system stats."""
    command = "show platform software infrastructure thread fastpath"
    output = _capture(command).replace("216 maximum", "215 maximum")
    assert runtime.parse("iosxe", command + ".", output) == runtime.parse(
        "iosxe", "show system stats", output
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, output)


def test_sparse_counters_without_now(runtime: Muninn) -> None:
    """Counter positions and slot timestamps survive missing values."""
    command = "show platform software cpm switch active bp active counters punt-inject"
    output = _capture(command).replace("975", "   ", 1)
    output = output.replace("Timestamp Now: May 27 08:09:31.013", "")
    result = runtime.parse("iosxe", command, output)
    assert result["traffic_types"]["SVL CTRL"] == {
        "packets": {"punt": 975},
        "drop": {"inject": 0, "punt": 8},
    }
    assert "timestamp_now" not in result
    assert result["timing"]["CTRL"]["RX"]["timestamps"]["0"] == "May 27 08:09:22.463"


@pytest.mark.parametrize("timestamp", ["N/A", ""])
def test_partial_packet_header(runtime: Muninn, timestamp: str) -> None:
    """Missing timestamps never consume the first row of packet data."""
    command = "show platform software cpm switch active b0 packets ipc tx"
    output = _capture(command).replace("Last 10 IPC TX", "Last -- not set N/A")
    output = output.replace("Dec 10 06:17:46.201", timestamp, 1)
    result = runtime.parse("iosxe", command, output)
    assert set(result) == {"packets"}
    packet = result["packets"]["1"]
    assert "timestamp" not in packet
    assert packet["data"][0].endswith("8100 0406")


def test_unassigned_tunnel(runtime: Muninn) -> None:
    """An empty ASIC cell preserves the assigned switch."""
    command = "show platform software distributed-ipsec tunnel-info"
    output = _capture(command, "002").replace("|    0 |", "|      |", 1)
    output = output.replace("6     |", "      |", 1)
    result = runtime.parse("iosxe", command, output)
    assert result["switches"]["1"]["0"] == {"platform": "C9300X"}
    assert result["tunnels"]["Tunnel201"] == {
        "if_id": "0x000000ED",
        "sadb_id": 1,
        "switch_number": 1,
    }


@pytest.mark.parametrize("table", ["drl", "l4r"])
def test_missing_subscriber_detail(runtime: Muninn, table: str) -> None:
    """A subscriber with no detail line does not borrow the following record."""
    command = "show platform software ess fp active " + table
    rows = _capture(command).splitlines()
    del rows[7]
    segments = runtime.parse("iosxe", command, "\n".join(rows))["segments"]
    first, second = next(iter(segments.values())).values()
    field = "in_rate" if table == "drl" else "srv_ip"
    assert field not in first
    assert field in second


def test_blank_policing_fields(runtime: Muninn) -> None:
    """Blank class, state, and input rate cells leave neighboring fields intact."""
    command = "show platform software ess fp active drl"
    output = _capture(command).replace("190", "   ", 1).replace("created", "", 1)
    output = output.replace("\n1 ", "\n  ", 1)
    record = runtime.parse("iosxe", command, output)["segments"]["0x004204de00000089"][
        "4326623"
    ]
    assert record["class_out"] == 191
    assert record["in_bc"] == 1000
    assert not {"in_rate", "class_in", "aom_state"}.intersection(record)


def test_sparse_redirect(runtime: Muninn) -> None:
    """The server port remains in place with blank address and handle cells."""
    command = "show platform software ess fp active l4r"
    output = (
        _capture(command)
        .replace("3001::1", " " * 7)
        .replace("37          created", "            idle")
    )
    record = runtime.parse("iosxe", command, output)["segments"]["0x004200fc00000018"][
        "4325629"
    ]
    assert record == {
        "class_in": 32,
        "class_out": 33,
        "srv_port": 80,
        "aom_state": "idle",
    }
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, _capture(command).replace("3001::1", "broken"))


def test_fixup_names_without_mask(runtime: Muninn) -> None:
    """Flag names are reported even when the mask is unavailable."""
    command = "show platform software evpn fp active encap-oce index 1 detail"
    output = _capture(command).replace("0x0001", "--")
    adj = runtime.parse("iosxe", command, output)["oces"][-1]
    assert "fixup_flags" not in adj
    assert adj["fixup_flag_names"] == ["ADJ_GRE"]


def test_zone_pair_columns(runtime: Muninn) -> None:
    """Full and wrapped pair names preserve endpoints and optional object IDs."""
    command = "show platform software firewall fp active pairs"
    rows = _capture(command).splitlines()
    rows[2] = "a" * 24 + rows[2][24:72]
    rows[3] = "b" * 30 + "\n" + " " * 24 + rows[3][24:]
    pairs = runtime.parse("iosxe", command, "\n".join(rows))["zone_pairs"]
    assert pairs["a" * 24] == {"source_zone": "z1", "destination_zone": "z2"}
    assert pairs["b" * 30]["source_zone"] == "z2"
    assert pairs["b" * 30]["obj_id"] == 2


@pytest.mark.parametrize(
    ("suffix", "row", "empty"),
    [
        ("cpu alloc", "Control plane cpu alloc: 0-1", "Control plane cpu alloc:"),
        ("ilpower port Gi1/0/14", "Timer:", "Timer:"),
        (
            "firewall rp active parameter-maps",
            "Global Number of Simultaneous Packet per Session :",
            "Global Number of Simultaneous Packet per Session :",
        ),
        (
            "firewall rp active parameter-maps",
            "dns              on",
            "dns              --",
        ),
        ("ilpower port Gi1/0/14", "Bad Power:        Stopped", "Bad Power: --"),
        ("ilpower port Gi1/0/14", "POST:                  Yes", "POST: N/A"),
        ("infrastructure punt", "Input Buffers = 2955942", "Input Buffers = --"),
    ],
)
def test_placeholder_duplicate(
    runtime: Muninn, suffix: str, row: str, empty: str
) -> None:
    """A placeholder still claims its label."""
    command = "show platform software " + suffix
    output = _capture(command).replace(row, empty + "\n" + row, 1)
    with pytest.raises(ParseError, match="(?i)duplicate"):
        runtime.parse("iosxe", command, output)


def test_idle_port(runtime: Muninn) -> None:
    """An idle port can lack detection data and report a textual power state."""
    command = "show platform software ilpower port Gi1/0/14"
    output = _capture(command).replace("PD Detected            Yes", "PD Detected")
    output = output.replace("PD power state:        0", "PD power state:        idle")
    output = output.replace("Spare Pair Power On:   0", "Spare Pair Power On:   off")
    port = runtime.parse("iosxe", command, output)["interfaces"][
        "GigabitEthernet1/0/14"
    ]
    assert "pd_detected" not in port
    assert port["pd_power_state"] == "idle"
    assert port["spare_pair_power_on"] == "off"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + "|count", output)


def test_sparse_punt_histogram(runtime: Muninn) -> None:
    """The histogram has right-aligned counts in both directions."""
    command = "show platform software infrastructure punt"
    output = _capture(command).replace("393823", " " * 6).replace("3749", "")
    bins = runtime.parse("iosxe", command, output)["packet_histogram"]["bins"]
    assert bins["0+"] == {"out_count": 317524}
    assert bins["500+"] == {"in_count": 1123362}


def test_cpm_traffic_and_empty_timestamps(runtime: Muninn) -> None:
    """Counter overflow and absent times must not change the traffic identity."""
    command = "show platform software cpm switch active bp active counters punt-inject"
    output = (
        _capture(command)
        .replace("SVL CTRL", "SVL LONGTRAFFIC")
        .replace("975", "   ", 1)
    )
    output = output.replace("SVL IPC", "SVL WRAPPED\n          ")
    output = output.replace("May 27 08:09:22.463", "").replace(
        "May 27 08:00:12.022", ""
    )
    result = runtime.parse("iosxe", command, output)
    assert result["traffic_types"]["SVL LONGTRAFFIC"]["packets"] == {"punt": 975}
    assert result["traffic_types"]["SVL WRAPPED"]["packets"]["inject"] == 224678
    rx = result["timing"]["CTRL"]["RX"]
    assert "0" not in rx["timestamps"]
    assert "maximum_gap_timestamp" not in rx
    with pytest.raises(ParseError, match="SVL DAD"):
        runtime.parse("iosxe", command, output.replace("SVL DAD", "SVL DAD 9"))


@pytest.mark.parametrize(
    ("table", "field", "value"), [("drl", "in_rate", 1), ("l4r", "srv_ip", "3001::1")]
)
def test_one_subscriber_detail(
    runtime: Muninn, table: str, field: str, value: int | str
) -> None:
    """An isolated first column still belongs to this subscriber."""
    command = "show platform software ess fp active " + table
    rows = _capture(command).splitlines()
    rows[7] = rows[7].split()[0]
    segments = runtime.parse("iosxe", command, "\n".join(rows))["segments"]
    first, second = next(iter(segments.values())).values()
    assert first[field] == value
    assert ("in_bc" if table == "drl" else "srv_port") not in first
    assert "qfp_hdl" in second


def test_empty_adjacency_fields(runtime: Muninn) -> None:
    """Empty interface and flag names leave the remaining adjacency intact."""
    command = "show platform software evpn fp active encap-oce index 1 detail"
    output = _capture(command).replace("Tunnel0", "").replace("ADJ_GRE", "UNKNOWN")
    adj = runtime.parse("iosxe", command, output)["oces"][-1]
    assert "interface_name" not in adj and "fixup_flag_names" not in adj
    assert adj["fixup_flags"] == "0x0001"


def test_null_map_bindings(runtime: Muninn) -> None:
    """Null bindings are omitted in both firewall reports."""
    command = "show platform software firewall fp active vrf-pmap-binding"
    output = _capture(command).replace("vrf-pmap", "(null)")
    assert runtime.parse("iosxe", command, output)["vrfs"]["green"] == {"vrf_id": 40}
    command = "show platform software firewall fp active zones"
    output = _capture(command).replace("(null),", "(null)   ,")
    assert runtime.parse("iosxe", command, output)["zones"]["in"] == {
        "zone_name": "in",
        "obj_id": 116,
    }


def test_wrapped_zone_pair_columns(runtime: Muninn) -> None:
    """Wrapped names can precede a missing ID or continue onto an ID line."""
    command = "show platform software firewall fp active pairs"
    rows = _capture(command).splitlines()
    rows[2] = "x" * 30 + "\n" + " " * 24 + rows[2][24:72]
    rows[3] = rows[3][:48] + "y" * 30 + "\n" + " " * 72 + "2"
    pairs = runtime.parse("iosxe", command, "\n".join(rows))["zone_pairs"]
    assert pairs["x" * 30] == {"source_zone": "z1", "destination_zone": "z2"}
    assert pairs["z2-z1"]["destination_zone"] == "y" * 30
    assert pairs["z2-z1"]["obj_id"] == 2
    with pytest.raises(ParseError, match="z1"):
        runtime.parse("iosxe", command, _capture(command).replace("z1-z2", " " * 5))


def test_protocol_columns(runtime: Muninn) -> None:
    """Use the status column for touching, wrapped, and malformed rows."""
    command = "show platform software firewall rp active parameter-maps"
    output = _capture(command).replace("Parameter Map Type: Parameter-Map\n", "", 1)
    output = output.replace("dns              on", "x" * 17 + "idle")
    output = output.replace("ftp              on", "y" * 19 + "\n" + " " * 25 + "off")
    maps = runtime.parse("iosxe", command, output)["parameter_maps"]
    assert "parameter_map_type" not in maps["global"]
    protocols = maps["log_param"]["application_protocol_control"]
    assert protocols["x" * 17] == "idle" and protocols["y" * 19] == "off"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse(
            "iosxe", command, output.replace("gtp              on", "bad row")
        )


def test_duplicate_rst_control(runtime: Muninn) -> None:
    """An omitted RST control still claims the field."""
    command = "show platform software firewall fp active parameter-maps"
    output = _capture(command).replace("half-open: On", "half-open: --, half-open: On")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output)


def test_punt_without_drop_or_cause_stats(runtime: Muninn) -> None:
    """Protocol counts keep their address family when preceding sections are absent."""
    command = "show platform software infrastructure punt"
    output = _capture(command)
    output = (
        output[: output.index("Punt drop stats:")]
        + output[output.index("FOR_US Control") :]
    )
    result = runtime.parse("iosxe", command, output)
    assert "punt_drop_stats" not in result and "punt_packet_causes" not in result
    assert result["for_us_control"]["IPv4"] == {"[proto=0]": 1407344}
