"""In-memory variations of IOS-XE interface and inventory captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_HUMAN = "show interface GigabitEthernet0/0/3 human-readable"
_MAC = "show interfaces HundredGigE1/0/0 mac-accounting"
_TUNNEL = "show interfaces Tunnel1 counters protocol status"
_VLAN = "show interface Gi1/0/1 vlan mapping"
_OPTICS = "show interfaces transceiver module 1"
_STATS = "show interfaces GigabitEthernet0/1/1 stat"
_PROPERTIES = "show interfaces transceiver properties"
_NAMED = 'show inventory "Power Supply Module 0"'


def _capture(command: str) -> str:
    directory = command.replace(" ", "_").replace("/", "_").replace('"', "")
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        _HUMAN,
        _MAC,
        _TUNNEL,
        _VLAN,
        _PROPERTIES,
        _OPTICS,
        _STATS,
        "show inventory OID",
        _NAMED,
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """A bad row after valid data must be visible in the error."""
    lines = _capture(command).rstrip().splitlines()
    lines.insert(-1 if lines[-1].endswith("#") else len(lines), "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, "\n".join(lines))


def test_down_interface(runtime: Muninn) -> None:
    """A down interface can omit all rate and counter lines."""
    text = (
        _capture(_HUMAN)
        .split("  5 minute")[0]
        .replace(
            "up, line protocol is up", "administratively down, line protocol is down"
        )
    )
    entry = runtime.parse("iosxe", _HUMAN, text)["interfaces"]["GigabitEthernet0/0/3"]
    assert entry["status"] == "administratively down"
    assert entry["line_protocol"] == "down"
    assert "input_rate_mbps" not in entry and "counters" not in entry


def test_mac_accounting(runtime: Muninn) -> None:
    """Only the interface-specific command has a capture."""
    text = _capture(_MAC).split(_MAC)[1].split("Output")[0]
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show interfaces mac-accounting", text)
    with pytest.raises(ParseError, match="0000.0c5d.92f9"):
        runtime.parse("iosxe", _MAC, text + text.splitlines()[3])
    text = (
        text.replace("(58)", "(-)")
        .replace("4038ms ago", "N/A")
        .replace("2493135ms ago", "never")
        .replace(", last: 20165ms ago", "")
    )
    entry = runtime.parse("iosxe", _MAC, text)["interfaces"][
        "HundredGigabitEthernet1/0/0"
    ]
    assert "output" not in entry
    rows = entry["input"]["mac_addresses"]
    assert rows["0000.0c5d.92f9"] == {"packets": 1, "bytes": 106}
    assert rows["0004.c059.c060"]["last_ms_ago"] == "never"
    assert "last_ms_ago" not in rows["00b0.64bc.4860"]


def test_protocol_names(runtime: Muninn) -> None:
    """Protocol names are open-ended, and canonical tunnel keys must be unique."""
    text = _capture(_TUNNEL).replace("Other", "New protocol")
    result = runtime.parse("iosxe", _TUNNEL, text)
    assert result["protocols_allocated"]["Tunnel1"][0] == "New protocol"
    empty = _capture(_TUNNEL).replace("Other, IP, IPv6", "none")
    assert (
        runtime.parse("iosxe", _TUNNEL, empty)["protocols_allocated"]["Tunnel1"] == []
    )
    with pytest.raises(ParseError, match="Tu1"):
        runtime.parse("iosxe", _TUNNEL, text + "\nTu1: IP")


def test_inventory_identifiers(runtime: Muninn) -> None:
    """Retain each serial number and its OID when a name repeats."""
    text = _capture("show inventory OID").split('NAME: "Slot')[0]
    with pytest.raises(ParseError, match="Chassis"):
        runtime.parse("iosxe", "show inventory OID", text + text)
    data = runtime.parse(
        "iosxe", "show inventory OID", text + text.replace("SLN", "XYZ")
    )
    first = data["additional_inventory"]["Chassis"]["FDO25030SLN"]
    assert first["oid"] == data["inventory"]["Chassis"]["oid"]

    with pytest.raises(ParseError, match="OID: 1.2"):
        runtime.parse(
            "iosxe", "show inventory OID", text.split("OID:")[0] + "OID: -\nOID: 1.2"
        )


@pytest.mark.parametrize(
    ("command", "source"),
    [
        ("show inventory", _NAMED),
        ("show interfaces transceiver", _OPTICS),
        ("show interfaces stats", _STATS),
    ],
)
def test_released_forms(runtime: Muninn, command: str, source: str) -> None:
    """Unfiltered forms still skip unrelated lines and accept repeated records."""
    text = _capture(source)
    expected = runtime.parse("iosxe", command, text)
    assert runtime.parse("iosxe", command, text + "\nextra banner\n" + text) == expected


def test_sparse_counters(runtime: Muninn) -> None:
    """A blank or placeholder must not shift the other switching path counts."""
    stats = _capture(_STATS).replace("1168407", " " * 7).replace("1772", "N/A")
    paths = runtime.parse("iosxe", _STATS, stats)["interfaces"]["GigabitEthernet0/1/1"][
        "switching_paths"
    ]
    assert paths["Processor"] == {"pkts_in": 1773, "pkts_out": 0, "chars_out": 0}
    assert "pkts_in" not in paths["Distributed Cache"]


def test_sparse_optics(runtime: Muninn) -> None:
    """The current and Tx power stay in their printed columns."""
    text = _capture(_OPTICS).replace("3.25", "    ").replace("-4.4", "")
    port = "TenGigabitEthernet1/2"
    assert runtime.parse("iosxe", _OPTICS, text)["interfaces"][port] == {
        "temperature": 50.3,
        "current": 9.9,
        "tx_power": -5.7,
    }
    wrapped = _capture(_OPTICS).replace("Te1/2", port + "\n").replace("9.9", "--")
    assert "current" not in runtime.parse("iosxe", _OPTICS, wrapped)["interfaces"][port]


def test_missing_readings(runtime: Muninn) -> None:
    """Missing fields leave neighboring settings, queue counts, and rates intact."""
    text = (
        _capture(_HUMAN)
        .replace(
            "up, line protocol is up", "idle, line protocol is stalled (no carrier)"
        )
        .replace("1000Mbps", "Unknown")
        .replace("loopback not set", "loopback unknown")
        .replace("4ce1.7660.7e43", "4CE1.7660.7E43")
        .replace("1500", "N/A")
        .replace("2772", "-")
        .replace("915.73", "--")
        .replace("510 no buffer", "N/A no buffer")
    )
    port = runtime.parse("iosxe", _HUMAN, text)["interfaces"]["GigabitEthernet0/0/3"]
    assert port["line_protocol_reason"] == "no carrier"
    assert port["address"] == port["bia"] == "4CE1.7660.7E43"
    assert not {"speed_mbps", "loopback_set", "mtu", "input_rate_mbps"} & port.keys()
    assert port["input_rate_kpps"] == 103.53
    assert port["input_queue"] == {"size": 0, "max": 375, "flushes": 0}
    assert "no_buffer" not in port["counters"]


def test_property_duplicates(runtime: Muninn) -> None:
    """A placeholder still occupies its property label."""
    row = "Media Type: unknown"
    text = _capture(_PROPERTIES).replace(row, row + "\nMedia Type: fiber", 1)
    with pytest.raises(ParseError, match="Media Type: fiber"):
        runtime.parse("iosxe", _PROPERTIES, text)


def test_mapping_placeholder(runtime: Muninn) -> None:
    """A two-word placeholder occupies one column."""
    text = _capture(_VLAN).replace("30             1", "not set        1")
    assert runtime.parse("iosxe", _VLAN, text)["mappings"]["20"] == {
        "operation": "1-to-1"
    }
    with pytest.raises(ParseError, match="Invalid"):
        runtime.parse("iosxe", _VLAN, text + "\n- - -")


def test_wrapped_inventory(runtime: Muninn) -> None:
    """Line breaks within quoted text and repeated prompts are CLI framing."""
    text = _capture(_NAMED)
    wrapped = text.replace('NAME: "Power Supply', 'NAME: "Power Sup\nply')
    wrapped = ("R1#" + _NAMED + "\n" + wrapped + "\nR1#").replace("\n", "\r\n")
    assert runtime.parse("iosxe", _NAMED, wrapped) == runtime.parse(
        "iosxe", _NAMED, text
    )


def test_optical_heading(runtime: Muninn) -> None:
    """Reject bad rows after the units heading and handle alarm markers."""
    text = _capture(_OPTICS).replace("50.3", "50.3 ++")
    assert runtime.parse("iosxe", _OPTICS, text) == runtime.parse(
        "iosxe", _OPTICS, _capture(_OPTICS)
    )
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "iosxe",
            _OPTICS,
            text.replace("---------    ", "broken row\n---------    ", 1),
        )
