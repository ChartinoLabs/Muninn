"""IOS-XE platform hardware row validation and partial reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_PREFIX = "show platform hardware "


def _capture(command: str) -> str:
    directory = (_PREFIX + command).replace(" ", "_").replace("/", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("cpp active feature nat datapath stats", "306"),
        ("cpp active statistics drop", "16702"),
        ("iomd 6/0 qos port 1 ingress queue stats", "4201076"),
        ("port 0/0/0 plim statistics", "250735325722"),
        ("slot R0 sensor consumer all", "-4797"),
        ("subslot 0/1 module host-if statistics", "3465186"),
        ("subslot 0/1 module interface GE0 statistics", "18753"),
        ("voltage margin rp active", "3296.87"),
    ],
)
def test_bad_counter(runtime: Muninn, command: str, value: str) -> None:
    """A malformed counter identifies the damaged row."""
    output = _capture(command).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_repeated_poll(runtime: Muninn) -> None:
    """Reject a repeated ID and timestamp, even if the value changes."""
    command = "slot R0 sensor consumer all"
    output = _capture(command).replace("15:52:36", "15:52:33")
    with pytest.raises(ParseError, match="15:52:33"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_partial_link(runtime: Muninn) -> None:
    """A new link state and missing speed can coexist with configured values."""
    command = "subslot 0/1 module interface GE0 status"
    output = _capture(command).split("In-Band")[0]
    output = output.replace("link Up", "link dormant").replace("speed 1000", "speed -")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    interface = result["interfaces"]["GigabitEthernet0"]
    assert interface["link"] == interface["mac_status"]["link"] == "dormant"
    assert interface["speed_config"] == "auto"
    assert "speed" not in interface and "speed" not in interface["mac_status"]
    assert "queue_tx_buff" not in interface


def test_partial_ha_state(runtime: Muninn) -> None:
    """Retain the reported state without making up the next role."""
    command = "cpp active system state"
    output = _capture(command).replace("next=ACTIVE_SOLO", "next=not set")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["platform_state"] == {"current": "ACTIVE_SOLO"}
    assert result["ha_state"]["role"] == result["platform_state"]


def test_duplicate_register(runtime: Muninn) -> None:
    """Do not overwrite an FPGA register when its address repeats."""
    command = "fpga switch 1"
    output = _capture(command).replace("0x00000004", "0x00000000")
    with pytest.raises(ParseError, match="FPGA Version"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_no_session_breakdown(runtime: Muninn) -> None:
    """A zero total need not list protocols."""
    command = "cpp active feature nat datapath stats"
    output = _capture(command).replace("8 udp 6 tcp 1 icmp 1", "0")
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert result["number_of_sessions"] == 0 and "sessions" not in result


def test_sparse_drops(runtime: Muninn) -> None:
    """An octet count can stand alone, and a long reason can wrap."""
    command = "cpp active statistics drop"
    reason = "Ipv4AclLookupMiss" * 3
    output = _capture(command).replace("59 ", "   ", 1)
    output = output.replace("Ipv4AclLookupMiss", reason + "\n")
    drops = runtime.parse("iosxe", _PREFIX + command, output)["global_drop_stats"]
    assert drops["BadUidbIdx"] == {"octets": 16702}
    assert drops[reason] == {"packets": 1000, "octets": 34000}


def test_cpp_placeholders(runtime: Muninn) -> None:
    """An indented image still belongs to the CPP report."""
    command = "cpp active system state"
    output = _capture(command).replace("(5 of", "(-- of").replace("CPP=0", "CPP=N/A")
    result = runtime.parse(
        "iosxe", _PREFIX + command, output.replace("Image:", "  Image:")
    )
    assert "registered" not in result and result["total"] == 5
    assert "cpp" not in result["ha_state"]
    assert result["image"].endswith("qfp-ucode-fugazi")


def test_blank_register(runtime: Muninn) -> None:
    """Keep a right-aligned description without a value."""
    command = "fpga switch 1"
    output = _capture(command).replace("0x00007059", "")
    output = output.replace("FPGA Version", " " * 12)
    registers = runtime.parse("iosxe", _PREFIX + command, output)["registers"]
    assert registers["0x00000004"] == {"value": "0x00000108"}
    assert registers["0x00000000"] == {"description": "Board ID"}


def test_group_limit_without_bandwidth(runtime: Muninn) -> None:
    """The group maximum must stay in its column on a down interface."""
    command = "iomd switch 1 1/0 portgroups"
    output = _capture(command).replace("admindown  10G", "admindown     ", 1)
    output = output.replace("down       10G", "idle          ", 1)
    groups = runtime.parse("iosxe", _PREFIX + command, output)["port_groups"]
    assert groups["3"]["max_bandwidth"] == "10G"
    assert groups["3"]["interfaces"]["TenGigabitEthernet1/1/0/9"] == {
        "status": "admindown"
    }
    assert groups["1"]["interfaces"]["TenGigabitEthernet1/1/0/1"] == {"status": "idle"}


@pytest.mark.parametrize("separator", ["", "\n" + " " * 38])
def test_full_interface_column(runtime: Muninn, separator: str) -> None:
    """Handle a status touching a long port name or on the next line."""
    command = "iomd 6/0 portgroups"
    name = "FourHundredGigabitEthernet6/0/12"
    output = _capture(command).replace(
        "TenGigabitEthernet6/0/1         up", name + separator + "dormant"
    )
    group = runtime.parse("iosxe", _PREFIX + command, output)["port_groups"]["1"]
    assert group["interfaces"][name] == {"status": "dormant", "bandwidth": "10G"}


def test_sparse_ingress_queue(runtime: Muninn) -> None:
    """Keep the TH2 count in place when TH1 and the starting queue are unavailable."""
    command = "iomd 6/0 qos port 1 ingress queue stats"
    output = _capture(command).replace("StartingQueue:0", "StartingQueue:--")
    output = output.replace("0     4201076", "      4201076")
    port = runtime.parse("iosxe", _PREFIX + command, output)["ports"]["1"]
    assert "starting_queue" not in port
    queue = port["enqueue_counters"]["1"]
    assert "enqueue_th1_bytes" not in queue and queue["enqueue_th2_bytes"] == 4201076


def test_sensor_columns(runtime: Muninn) -> None:
    """A blank reading must not turn a number in the name into the ID."""
    command = "slot 0 sensor producer all"
    output = _capture(command).replace("Registered", "unknown")
    output = output.replace("42  C", "    C", 1)
    name = "Temperature: Front"
    output = output.replace("Temp: Front       ", name + "\n" + " " * 18)
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert "registration" not in result
    assert result["sensors"]["0"]["name"] == name
    assert result["sensors"]["6"] == {
        "name": "Temp: Middle 2",
        "polls": {"03:10:18": {}},
    }


def test_ge_columns(runtime: Muninn) -> None:
    """Replacing a counter with a shorter placeholder must not split its neighbor."""
    command = "subslot 0/1 module host-if statistics"
    output = _capture(command).replace("41355", "N/A")
    ge = runtime.parse("iosxe", _PREFIX + command, output)["ge_statistics"]
    assert ge["pkt forwarded"] == {
        "rx_bytes": 3325326,
        "tx_frames": 41438,
        "tx_bytes": 3465186,
    }


@pytest.mark.parametrize("gap", ["   ", "\n" + " " * 20])
def test_hqf_columns(runtime: Muninn, gap: str) -> None:
    """Keep sparse HQF counters with their queues after a long label."""
    command = "subslot 0/1 module interface GE0 statistics"
    output = _capture(command).replace("0                     69", " " * 22 + "69")
    label = "Packets for transmission"
    output = output.replace("Tx Bytes            ", label + gap)
    queues = runtime.parse("iosxe", _PREFIX + command, output)["hqf_queue_stats"]
    assert queues["LP"][label] == 1015174
    assert "Tx Packets" not in queues["HP1"] and queues["HP2"]["Tx Packets"] == 69


def test_partial_qos(runtime: Muninn) -> None:
    """Omit individual unavailable profile and scheduling values."""
    command = "subslot 0/1 module interface GE1 status"
    output = _capture(command).replace("[24 -", "[-- -").replace("106,", "N/A,")
    output = output.replace("Weight: 255", "Weight: not set").replace(
        "tx buff 0", "tx buff not set", 1
    )
    interface = runtime.parse("iosxe", _PREFIX + command, output)["interfaces"][
        "GigabitEthernet1"
    ]
    assert "common_qos_profile_start" not in interface
    assert interface["common_qos_profile_end"] == 104
    assert interface["qos_profiles"]["LP"] == {"cos": 1, "tc": 1}
    assert interface["priority_queues"]["LP"] == {
        "cos": 1,
        "tc": 1,
        "config_weight": 20,
    }
    assert "0" not in interface["queue_tx_buff"]


def test_sparse_voltage(runtime: Muninn) -> None:
    """Keep the nominal voltage independent of a missing measurement."""
    command = "voltage margin rp active"
    output = (
        _capture(command)
        .replace("max chnl 16", "max chnl -")
        .replace("3296.87", " " * 7)
    )
    result = runtime.parse("iosxe", _PREFIX + command, output)
    assert "max_chnl" not in result
    rail = result["channels"]["0"]
    assert "voltage_mv" not in rail and rail["nominal_voltage_mv"] == 3300


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("subslot 0/1 module host-if status", "DSP_MAC:    N/A"),
        ("subslot 0/1 module interface GE1 status", "None Trust mode"),
    ],
)
def test_repeated_placeholder(runtime: Muninn, command: str, row: str) -> None:
    """Placeholder rows still have unique labels."""
    output = _capture(command).replace(row, f"{row}\n{row}")
    with pytest.raises(ParseError, match=row):
        runtime.parse("iosxe", _PREFIX + command, output)


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("fpga switch 1", "0x00000004"),
        ("voltage margin rp active", "1        CPU_P1P8V"),
        ("iomd 6/0 qos port 1 ingress queue stats", "DATA Port:1 Drop"),
    ],
)
def test_invalid_separator(runtime: Muninn, command: str, marker: str) -> None:
    """Two missing cells without an identifier are not a table divider."""
    output = _capture(command).replace(marker, "- -\n" + marker)
    with pytest.raises(ParseError, match="- -"):
        runtime.parse("iosxe", _PREFIX + command, output)


def test_row_after_queue_note(runtime: Muninn) -> None:
    """Identify an unexpected row after the units note."""
    command = "iomd 6/0 qos port 1 ingress queue stats"
    output = _capture(command).replace("av35top_7slot#", "unreadable")
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("iosxe", _PREFIX + command, output)
