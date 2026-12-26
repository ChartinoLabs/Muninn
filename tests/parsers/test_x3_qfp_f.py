"""Edge cases for IOS-XE QFP reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_QFP = "show platform hardware qfp active "
_SCB = _QFP + "feature firewall ucode scb a a a a a a a detail"


def _capture(command: str) -> str:
    directory = command.replace(" ", "_").replace("/", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob("*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        (_QFP + "interface if-name Port-channel1", "bucket[02]"),
        (_QFP + "interface if-name HundredGigE0/1/0 path", "BAF Port"),
        (_QFP + "interface if-name gigabitEthernet 0/0/0 statistics", "McastIpv4"),
        (_QFP + "system state", "cpp_driver0"),
        (_QFP + "tcam resource-manager usage", "Current free cell entries"),
        (_QFP + "bqs 0 ipm mapping", "RP0 Low"),
        (_QFP + "bqs 0 opm mapping", "Drain Low"),
        (_QFP + "bqs 0 opm statistics channel all", "0000416122"),
        (_QFP + "statistics drop clear", "BadUidbSubIdx"),
        (_QFP + "statistics drop history", "Ipv4NoAdj"),
        (_QFP + "statistics drop history clear", "Ipv6NoRoute"),
        (_SCB, "Session ID:0x00C31BAA"),
        ("show platform software firewall qfp active runtime", "VRF Global Action"),
        ("show platform software firewall qfp active runtime", "vpn: 1 zone"),
        ("show platform software nat fp active qfp-stats", "addr range"),
    ],
)
def test_bad_rows(runtime: Muninn, command: str, marker: str) -> None:
    """An invalid or duplicate row must be identifiable in the error."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    for extra in (row, "unreadable row"):
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output.replace(row, f"{row}\n{extra}", 1))
        assert extra.strip() in str(exc.value)


def test_partial_interface(runtime: Muninn) -> None:
    """Keep a down interface with no features or transmit UIDB."""
    command = _QFP + "interface if-name NVI0"
    output = _capture(command).split("Interface Relationships")[0]
    output = (
        output.replace("NVI0", "Gi1").replace("VALID", "DOWN").replace("262113", "--")
    )
    entry = runtime.parse("iosxe", command.replace("NVI0", "Gi1"), output)[
        "interfaces"
    ]["GigabitEthernet1"]
    assert entry["state"] == "DOWN"
    assert "tx_uidb" not in entry and "protocols" not in entry


def test_standby_channel(runtime: Muninn) -> None:
    """Read hexadecimal counters independently even when one cell is missing."""
    command = _QFP + "bqs 0 ipm statistics channel all"
    standby = command.replace("active bqs 0", "standby bqs 1")
    output = _capture(command).replace(command, standby).replace("0000c40f64", "N/A")
    entry = runtime.parse("iosxe", standby, output)["channels"]["7"]
    assert entry == {"good_bytes": 0x016A5004B0, "bad_packets": 0, "bad_bytes": 0}


def test_session_variants(runtime: Muninn) -> None:
    """Retain repeated values and omit missing readings on a closing session."""
    output = _capture(_SCB).replace(
        "open, nxt_timeout: 3000", "closing, nxt_timeout: --"
    )
    output = output.replace("ha nak cnt: 0", "ha nak cnt: --").replace(
        "vasileft1 (65514)", "not set (65514)"
    )
    sessions = runtime.parse("iosxe", _SCB, output)["sessions"]
    assert sessions["0x00C31BAA"]["scb_state"] == "closing"
    assert "next_timeout" not in sessions["0x00C31BAA"]
    first = sessions["0x00C31BAA"]
    assert "ha_nak_count" not in first and first["rg"] == 0
    assert "egress_interface" not in first and first["egress_interface_id"] == 65514
    assert len(sessions["0x00C31BAC"]["tags"]) == 2
    assert len(sessions["0x00C31BAB"]["cxsc_cft_fids"]) == 2


def test_runtime_placeholders(runtime: Muninn) -> None:
    """Missing limit and address family values leave adjacent counters intact."""
    command = "show platform software firewall qfp active runtime"
    output = (
        _capture(command)
        .replace("limit(5):", "limit(--):")
        .replace("ipv4 4106, ipv6 65535", "ipv4 4106, ipv6 N/A")
    )
    result = runtime.parse("iosxe", command, output)
    assert "ack_limit" not in result and result["ack_exceeds_limit"] == 0
    vrf = result["vrfs"]["__Platform_iVRF:ID00"]
    assert vrf["ipv4"] == 4106 and "ipv6" not in vrf


@pytest.mark.parametrize(
    ("command", "original", "edited"),
    [
        ("interface if-name NVI0", "Channel: 0", "Channel: --\nChannel: 5"),
        ("interface if-name NVI0", "IPV4_OUTPUT_VFR", "IPV4_OUTPUT_VFR\ngarbage"),
        ("system state", "ignore_fault:", "ignore_fault: --\nignore_fault:"),
        ("bqs 0 ipm mapping", "CFIFO", "CFIFO\n99 garbage row"),
        ("bqs 0 ipm mapping", "0        1", "0        1\n" + " " * 27 + "garbage"),
    ],
)
def test_invalid_rows(
    runtime: Muninn, command: str, original: str, edited: str
) -> None:
    """Reject duplicate labels and malformed rows even around placeholders."""
    command = _QFP + command
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, _capture(command).replace(original, edited))


@pytest.mark.parametrize("missing", ["--", "  "])
def test_member_without_handle(runtime: Muninn, missing: str) -> None:
    """Retain the member name when its handle is unavailable."""
    command = _QFP + "interface if-name Port-channel1"
    output = _capture(command).replace("46  ", missing + "  ")
    entry = runtime.parse("iosxe", command, output)["interfaces"]["Port-channel1"]
    assert entry["member_interfaces"]["TenGigabitEthernet3/1/0"] == {}


def test_egress_without_remap(runtime: Muninn) -> None:
    """An empty ingress section can precede a populated egress path."""
    command = _QFP + "interface if-name HundredGigE0/1/0 path"
    output = _capture(command)
    output = output.split("Remap table")[0] + output[output.index("Egress Path") :]
    layer = runtime.parse("iosxe", command, output)["esi_layer"]
    assert layer == {"egress_esi_channel": "0x3000007", "egress_baf_header": "0x0"}


def test_sparse_traffic(runtime: Muninn) -> None:
    """Preserve alignment without a handle or one of the traffic columns."""
    command = _QFP + "interface if-name gigabitEthernet 0/0/0 statistics"
    output = _capture(command).replace("Platform Handle 7", "")
    output = output.replace("4             306", "              306").replace("246", "")
    result = runtime.parse("iosxe", command, output)
    assert "platform_handle" not in result
    assert result["receive_stats"]["Ipv4"] == {"octets": 306}
    assert result["transmit_stats"]["Ipv4"] == {"packets": 3}


def test_partial_drop_counts(runtime: Muninn) -> None:
    """Read a drop count without the clearing time or octets."""
    command = _QFP + "statistics drop clear"
    output = _capture(command).split("\n", 1)[1].replace("46423", "")
    output = output.replace("22516", "not applicable")
    result = runtime.parse("iosxe", command, output)
    assert "last_clearing" not in result
    assert result["global_drop_stats"]["BadUidbSubIdx"] == {"packets": 584}
    assert result["global_drop_stats"]["Disabled"] == {"packets": 285}


def test_blank_hex_counters(runtime: Muninn) -> None:
    """Keep the bad packet count between two blank columns."""
    command = _QFP + "bqs 0 ipm statistics channel all"
    output = _capture(command).replace(
        "016a5004b0 0000000000 0000000000", "           0000000001"
    )
    assert runtime.parse("iosxe", command, output)["channels"]["7"] == {
        "good_packets": 0xC40F64,
        "bad_packets": 1,
    }


@pytest.mark.parametrize("gap", ["", "\n" + " " * 27])
def test_channel_columns(runtime: Muninn, gap: str) -> None:
    """Separate a filled or wrapped channel name from a sparse mapping."""
    command = _QFP + "bqs 0 ipm mapping"
    name = "InternalTrafficIPM01"
    output = _capture(command).replace("CC3 Low             ", name + gap)
    output = output.replace("CC3 Hi              ", name + "A ")
    output = output.replace("SPI0           0        1", "SPI0                    1")
    channels = runtime.parse("iosxe", command, output)["channels"]
    assert channels["1"] == {"name": name, "interface": "SPI0", "cfifo": 1}
    assert channels["2"]["name"] == name + "A"


def test_sparse_drain(runtime: Muninn) -> None:
    """Keep the drain bit and interface without a logical channel."""
    command = _QFP + "bqs 0 opm mapping"
    output = f"R1#{command}\n" + _capture(command).replace("GPM             0", "GPM")
    entry = runtime.parse("iosxe", command, output)["channels"]["55"]
    assert entry == {"name": "Drain Low", "interface": "GPM", "drain_mode": True}


def test_wrapped_interfaces(runtime: Muninn) -> None:
    """Read the second interface after a line break."""
    output = _capture(_SCB).replace("(1014), vasileft1", "(1014),\n  vasileft1")
    entry = runtime.parse("iosxe", _SCB, output)["sessions"]["0x00C31BAA"]
    assert entry["egress_interface"] == "vasileft1"


def test_partial_runtime(runtime: Muninn) -> None:
    """Keep partial VRFs and the global AVC counter outside the L2 table."""
    command = "show platform software firewall qfp active runtime"
    output = _capture(command).replace("0x00000020", "--").replace("id=3:", "id=--:")
    output = output.replace("vrf_namehash 712b9b92383e5f4 ipv4 4, ipv6 503316482", "")
    output = (
        output[: output.index("VRF Global Action")]
        + output[output.index("AVC stats") :]
    )
    result = runtime.parse("iosxe", command, output)
    assert "FW Configured" not in result["flags"]
    assert result["avc_stats_table_index_out_of_range"] == 0
    assert "id" not in result["vrfs"]["1"]
    assert result["vrfs"]["Mgmt-intf"] == {"id": 4}
