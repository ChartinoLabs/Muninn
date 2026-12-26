"""Edge cases based on the Cisco ASA captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    folder = Path(__file__).parent / "cisco_asa" / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


_COMMANDS = sorted(
    folder.name.replace("_", " ")
    for folder in Path(__file__).with_name("cisco_asa").glob("show_*")
)


@pytest.mark.parametrize("command", _COMMANDS)
def test_terminal_framing(command: str) -> None:
    """An ASA context prompt can include a role or configuration mode."""
    text = _capture(command)
    wrapped = f"fw/admin(config)# {command}\n{text}\nfw/admin(config)#"
    assert Muninn.parse("asa", command, wrapped.replace("\n", "\r\n")) == Muninn.parse(
        "asa", command, text
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_unreadable_row(command: str) -> None:
    """An unrecognized row must be identifiable in the parse error."""
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("asa", command, _capture(command) + "\nunreadable row")


def test_peer_state_and_asdot() -> None:
    """Preserve dotted AS numbers and multiword neighbor states."""
    command = "show bgp summary"
    text = (
        _capture(command)
        .replace("65045", "1.101")
        .replace("196 ", "2.42 ")
        .replace("Idle", "Idle (Admin)")
        .replace("172.16.243.53", "172.16.243.53\n")
        .replace("19905", "-")
    )
    result = Muninn.parse("asa", command, text)
    assert result["local_as"] == "1.101"
    assert "msg_rcvd" not in result["neighbors"]["172.16.243.53"]
    peer = result["neighbors"]["172.16.248.53"]
    assert peer["remote_as"] == "2.42"
    assert peer["state"] == "Idle (Admin)"
    assert "prefixes_received" not in peer


def test_duplicate_and_shared_address() -> None:
    """Keep two bindings for an address and reject an exact duplicate."""
    command = "show arp"
    text = _capture(command)
    row = text.splitlines()[0]
    with pytest.raises(ParseError, match="Repeated ARP"):
        Muninn.parse("asa", command, text + "\n" + row)
    extra = [row.replace("outside", "inside"), row.replace(" 15", " alias")]
    result = Muninn.parse("asa", command, "\n".join([text, *extra]))
    bindings = result["arp_entries"]["1.2.3.4"]
    assert bindings["inside"][0]["age"] == 15
    assert bindings["outside"][1] == {"mac_address": "444e.6df8.b97e", "flag": "alias"}


def test_incomplete_route() -> None:
    """A prefix at the end of the capture must have a path."""
    command = "show route"
    text = _capture(command).split(" [110/50]")[0]
    with pytest.raises(ParseError, match="172.23.100.0"):
        Muninn.parse("asa", command, text)


@pytest.mark.parametrize(
    "command",
    [
        "arp",
        "asp drop",
        "bgp summary",
        "failover",
        "interface detail",
        "interface ip brief",
        "route",
    ],
)
def test_ftd_skips_unrecognized_rows(command: str) -> None:
    """Released FTD commands tolerate unrecognized rows."""
    folder = Path(__file__).parent / "cisco_ftd" / ("show_" + command.replace(" ", "_"))
    text = next(folder.glob("001_*/input.txt")).read_text()
    original = Muninn.parse("ftd", "show " + command, text)
    edited = text + "\n  unreadable row"
    assert Muninn.parse("ftd", "show " + command, edited) == original


def test_brief_missing_columns() -> None:
    """Multiword states and blank methods stay in their columns."""
    command = "show interface ip brief"
    text = _capture(command).replace(
        "administratively down down", "administratively down"
    )
    text = text.replace("YES unset", "YES      ")
    rows = Muninn.parse("asa", command, text)["interfaces"]
    assert rows["GigabitEthernet1/4"]["status"] == "administratively down"
    assert "protocol" not in rows["GigabitEthernet1/4"]
    assert "method" not in rows["Virtual0"]
    assert rows["Virtual0"]["status"] == "up"


def test_module_empty_cells_and_bad_divider() -> None:
    """Respect empty fields and validate dividers even in empty sections."""
    command = "show module"
    text = _capture(command).replace("ASA5515 ", " " * 8)
    row = Muninn.parse("asa", command, text)["modules"]["0"]
    assert "model" not in row and row["serial_number"] == "FCH199999FQ"
    lines = _capture(command, "003").splitlines()
    lines[lines.index(next(line for line in lines if "SSM" in line)) + 1] = (
        "bad divider"
    )
    with pytest.raises(ParseError, match="bad divider"):
        Muninn.parse("asa", command, "\n".join(lines))


def test_wrapped_names() -> None:
    """Read wrapped component and interface names."""
    command = "show inventory"
    text = _capture(command).replace("Chassis", "Chas\nsis")
    assert "Chassis" in Muninn.parse("asa", command, text)["inventory"]
    command = "show nameif"
    text = (
        _capture(command)
        .replace("GigabitEthernet0/0", "TenGigabitEthernet123/123.1234\n")
        .replace("outside                    0", "outside")
    )
    row = Muninn.parse("asa", command, text)["interfaces"][
        "TenGigabitEthernet123/123.1234"
    ]
    assert row == {"nameif": "outside"}


def test_partial_traffic() -> None:
    """Keep totals and rates when individual counters are unavailable."""
    command = "show traffic"
    text = _capture(command).replace("4501617383", "--").replace("30943", "N/A")
    text = "\n".join(line for line in text.splitlines() if "174001 bytes" not in line)
    port = Muninn.parse("asa", command, text)["interfaces"]["GigabitEthernet0/0"]
    assert port["received"] == {"seconds": 1799431.27, "bytes": 314808980561}
    assert "input_packets_per_second" not in port["rates"]["1"]
    assert port["rates"]["1"]["input_bytes_per_second"] == 2164029


@pytest.mark.parametrize(
    ("command", "case", "before", "after", "field"),
    [
        ("asp drop", "001", "23", "--", "count"),
        ("access-list", "001", "hitcnt=0", "hitcnt=-", "hit_count"),
        ("cpu usage detailed", "001", "35.0", "N/A", "total"),
        ("failover", "002", "30858", "-", "active_time_seconds"),
        ("interface", "001", "MTU 1500", "MTU --", "mtu"),
        ("interface detail", "001", "11928867434", "-", "packets"),
        ("logging", "001", "10003", "--", "messages_logged"),
        ("logging", "003", "393859", "-", "tx"),
        ("resource usage", "001", "176981", "-", "current"),
        ("route", "001", "110/50", "110/-", "metric"),
        (
            "version",
            "001",
            "Device Manager Version 7.5(2)",
            "",
            "device_manager_version",
        ),
        ("version", "001", "irq 11", "irq --", "irq"),
        ("xlate", "001", "flags s idle", "flags -- idle", "flags"),
    ],
)
def test_omitted_value(
    command: str, case: str, before: str, after: str, field: str
) -> None:
    """Only the missing field should change."""
    command = "show " + command
    text = _capture(command, case)
    expected = Muninn.parse("asa", command, text)
    actual = Muninn.parse("asa", command, text.replace(before, after, 1))
    assert _missing_fields(expected, actual) == [field]


def _missing_fields(expected: object, actual: object) -> list[str]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        assert actual.keys() <= expected.keys()
        missing = list(expected.keys() - actual.keys())
        for key, value in actual.items():
            missing.extend(_missing_fields(expected[key], value))
        return missing
    if isinstance(expected, list) and isinstance(actual, list):
        return [
            key
            for x, y in zip(expected, actual, strict=True)
            for key in _missing_fields(x, y)
        ]
    assert expected == actual
    return []


@pytest.mark.parametrize(
    ("command", "before", "after"),
    [
        ("asp table vpn-context detail", "VPN Filter = <none>", "bogus = -"),
        ("resource usage", "S = System:", "S = System: bogus"),
        ("xlate", "Flags:", "Flags: bogus"),
        ("access-list", "eq ssh", "bogus"),
        (
            "logging",
            "Global TCP syslog stats::",
            "Global TCP syslog stats::\nGlobal TCP syslog stats::",
        ),
        (
            "version",
            "Serial Number:",
            "Active Timebased Activation Key:\n"
            "Active Timebased Activation Key:\nSerial Number:",
        ),
    ],
)
def test_invalid_fields(command: str, before: str, after: str) -> None:
    """Reject malformed fields, legends and duplicate headings."""
    command = "show " + command
    text = _capture(command, "002" if command == "show resource usage" else "001")
    with pytest.raises(ParseError, match=after.splitlines()[0]):
        Muninn.parse("asa", command, text.replace(before, after, 1))


def test_blank_nameif() -> None:
    """A security level can be the only value after the interface."""
    command = "show nameif"
    text = _capture(command).replace("outside", " " * 7)
    row = Muninn.parse("asa", command, text)["interfaces"]["GigabitEthernet0/0"]
    assert row == {"security": 0}


def test_wrapped_interface_and_queue_placeholders() -> None:
    """A wide port and unavailable counters must not shift adjacent data."""
    command = "show interface detail"
    text = (
        _capture(command)
        .replace('GigabitEthernet0/0 "folink"', 'GigabitEthernet0/0\n "folink"')
        .replace("line protocol is up", "line protocol is --", 1)
        .replace("18 broadcasts", "- broadcasts", 1)
        .replace("511/311", "N/A/311", 1)
    )
    ports = Muninn.parse("asa", command, text)["interfaces"]
    port = ports["GigabitEthernet0/0"]
    assert "line_protocol" not in port and "broadcasts" not in port["counters"]
    queue = ports["Internal-Data0/0"]["queue_stats"]["RX"]["00"]
    assert "blocks_free_current" not in queue and queue["blocks_free_low"] == 311
