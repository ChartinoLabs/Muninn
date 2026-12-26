"""Junos system command edge cases derived from captured output."""

from pathlib import Path
from typing import Any

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_OS = "juniper_junos"


def _capture(command: str) -> str:
    """Read a captured CLI reply."""
    folder = Path(__file__).parent / _OS / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show arp",
        "show firewall",
        "show firewall log",
        "show log messages",
        "show ddos-protection protocols arp",
        "show services accounting flow",
        "show system users",
        "show system queues",
        "show system statistics",
        "show system core-dumps",
        "show snmp statistics",
        "ping 10.189.5.94 count 5",
        "traceroute 10.135.0.2 no-resolve",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Include the offending row in the error even after valid data."""
    with pytest.raises(ParseError, match="ValueError: .*bad-row"):
        runtime.parse(_OS, command, _capture(command) + "\nbad-row")


@pytest.mark.parametrize(
    "command",
    [
        "show system buffers",
        "show system statistics",
        "show system queues",
        "show system core-dumps",
        "show system uptime",
        "show system storage",
    ],
)
def test_no_forwarding(runtime: Muninn, command: str) -> None:
    """Both forms return the same data with or without role prompts."""
    source = command + " no-forwarding" if command == "show system storage" else command
    output = _capture(source)
    expected = runtime.parse(_OS, command, output)
    wrapped = f"{{primary:node0}}\n{output}\n{{master}}"
    assert runtime.parse(_OS, command + " no-forwarding", wrapped) == expected


def test_repeated_socket(runtime: Muninn) -> None:
    """Accept new states and reject a repeated socket pair."""
    command = "show system connections"
    output = _capture(command).replace("ESTABLISHED", "DOWN")
    sockets = runtime.parse(_OS, command, output)["connections"]["tcp4"]
    assert sockets["10.1.0.192.22"]["10.1.0.1.56714"]["state"] == "DOWN"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(_OS, command, output.replace("56708", "56714"))


def test_partial_accounting(runtime: Muninn) -> None:
    """Do not coerce placeholders to numbers or populate absent counters."""
    command = "show services accounting flow"
    output = _capture(command).replace("Flow bytes: 0", "Flow bytes: N/A")
    entry: Any = runtime.parse(_OS, command, output)["interfaces"]["ms-9/0/0"]
    assert entry["flow_packets"] == 0 and "flow_bytes" not in entry


def test_ping_loss(runtime: Muninn) -> None:
    """Do not invent replies or timing values on complete loss."""
    output = _capture("ping 10.189.5.94 count 5")
    lines = [
        line
        for line in output.splitlines()
        if "bytes from" not in line and "round-trip" not in line
    ]
    output = "\n".join(lines).replace(
        "5 packets received, 0%", "0 packets received, 100%"
    )
    result = runtime.parse(_OS, "ping 10.189.5.94 count 5", output)
    assert result["packet_loss_percent"] == 100
    assert "round_trip" not in result and "replies" not in result


def test_uptime_compatibility(runtime: Muninn) -> None:
    """Preserve the released result even with extra text around the summary."""
    command = "show system uptime"
    output = _capture(command)
    expected = runtime.parse(_OS, command, output)
    assert "summary_time" not in expected
    wrapped = output.replace("by admin", "by admin via cli") + "\nextra line"
    assert runtime.parse(_OS, command, wrapped) == expected


def test_arp_columns(runtime: Muninn) -> None:
    """Keep the interface aligned when the name wraps or is blank."""
    command = "show arp"
    output = _capture(command).replace("fpc0", "    ").replace("none", "")
    entry: Any = runtime.parse(_OS, command, output)["arp_entries"]["172.16.64.16"]
    assert entry == {"interface": "em1.0", "mac_address": "00:50:56:ff:c5:c3"}
    name = "long-hostname.example.network"
    output = _capture(command).replace("fpc0", name + "\n")
    entry: Any = runtime.parse(_OS, command, output)["arp_entries"]["172.16.64.16"]
    assert entry["interface"] == "em1.0" and entry["name"] == name


def test_queue_columns(runtime: Muninn) -> None:
    """Retain partial and wrapped queue rows."""
    command = "show system queues"
    output = _capture(command).replace("132", "").replace("12500000", "N/A")
    output = output.replace("ge-0/0/0", "ge-0/0/0.123456789\n        ")
    queues = runtime.parse(_OS, command, output)["output_interfaces"]
    assert queues["ge-0/0/0.123456789"]["drops"] == 3
    assert "drops" not in queues["ge-0/0/2"]
    assert queues["ge-0/0/2"]["max_packets"] == 4166
    assert "max_bytes" not in queues["fxp0"]


def test_firewall_columns(runtime: Muninn) -> None:
    """Read both counts after a wrapped counter name."""
    command = "show firewall"
    name = "long-counter-" * 4
    output = _capture(command).replace("block", name + "\n        ", 1)
    output = output.replace("0                    0", "-                    8", 1)
    filters = runtime.parse(_OS, command, output)["filters"]
    assert filters["ICMP_ACL_filter"]["counters"][name] == {"packets": 8}


def test_firewall_log_columns(runtime: Muninn) -> None:
    """Keep protocol and source aligned when adjacent columns are empty."""
    command = "show firewall log"
    output = _capture(command).replace("ge-0/0/0.0", " " * 10).replace("10.70.0.1", "")
    event = runtime.parse(_OS, command, output)["log"][0]
    assert "interface" not in event and "destination_address" not in event
    assert event["protocol"] == "TCP" and event["source_address"] == "10.70.0.2"


def test_user_columns(runtime: Muninn) -> None:
    """Keep the login and command in their own columns."""
    command = "show system users"
    output = _capture(command).replace("10.1.0.1", " " * 8).replace("-cl", "", 1)
    output = output.replace("56 -cl", "   -cli (cli)")
    sessions = runtime.parse(_OS, command, output)["sessions"]
    assert sessions["pts/0"] == {"user": "cisco", "login": "2:35AM"}
    assert sessions["pts/1"]["what"] == "-cli (cli)"
    assert "idle" not in sessions["pts/1"]


def test_storage_wrap(runtime: Muninn) -> None:
    """Preserve mount data across a wrapped filesystem name."""
    command = "show system storage no-forwarding"
    name = "/dev/gpt/long-partition-name"
    output = (
        _capture(command).replace("/dev/gpt/junos", name + "\n").replace("1.2G", "-")
    )
    mount = runtime.parse(_OS, command, output)["mounts"]["/.mount"]
    assert mount["filesystem"] == name and mount["available"] == "17G"
    assert "used" not in mount


def test_ddos_counts(runtime: Muninn) -> None:
    """Keep the flow counts when the state is blank."""
    command = "show ddos-protection protocols rsvp"
    output = _capture(command).replace("580528875", "--").replace("Active", "")
    packet = runtime.parse(_OS, command, output)["protocol_groups"]["RSVP"]["aggregate"]
    assert "received" not in packet["system_wide"]
    assert packet["fpc_slots"]["0"]["flow_counts"]["Subscriber"] == {
        "current": 0,
        "total_detected": 0,
    }


def test_partial_aggregation(runtime: Muninn) -> None:
    """Retain the flow boundary even if the byte count is unavailable."""
    command = (
        "show services accounting aggregation template template-name xflow2 extensive"
    )
    folder = Path(__file__).parent / _OS / command.replace(" ", "_")
    output = (folder / "003_labels/input.txt").read_text().replace("299792", "-")
    output = output.replace("1014", "N/A").replace("184", "--")
    record = runtime.parse(_OS, command, output)["flows"][0]
    assert record == {
        "mpls_labels": {"2": 16, "3": 0},
        "output_snmp_interface_index": 624,
        "packet_count": 2,
    }


def test_tnp_counts(runtime: Muninn) -> None:
    """Keep both occurrences in order under one counter label."""
    command = "show system statistics"
    output = _capture(command).replace(
        "0 Hello packets dropped", "3 Hello packets dropped", 1
    )
    output = output.replace("52538606 data packets", "- data packets")
    protocols = runtime.parse(_OS, command, output)["protocols"]
    assert protocols["tnp"][0]["counters"]["Hello packets dropped"] == [
        {"value": 3},
        {"value": 0},
    ]
    assert protocols["Tcp"][0]["groups"]["packets sent"]["data packets"] == {
        "bytes": 49634888
    }


def test_trace_timeouts(runtime: Muninn) -> None:
    """Keep each timeout in its original probe position."""
    command = "traceroute 10.135.0.2 no-resolve"
    output = _capture(command).replace("1.142 ms", "*")
    output = output.replace("10.135.0.2  1.734 ms  1.234 ms  0.855 ms", "* * *")
    hops = runtime.parse(_OS, command, output)["hops"]
    assert hops["1"]["probes"] == [
        {"time_ms": 1.792},
        {"timed_out": True},
        {"time_ms": 0.831},
    ]
    assert hops["2"] == {"probes": [{"timed_out": True}] * 3}


@pytest.mark.parametrize(
    ("command", "printed", "replacement", "path"),
    [
        ("show system information", "Family: junos", "", "family"),
        ("show system users", "0.28", "--", "load_average_1m"),
        ("show system storage no-forwarding", "1.2G", "    ", "mounts /.mount used"),
        (
            "show system connections",
            "0      0",
            "       0",
            "connections tcp4 *.33081 *.* recv_q",
        ),
        ("show firewall log", "TCP", "   ", "log 0 protocol"),
        (
            "show services accounting usage",
            "1%",
            "-%",
            "interfaces ms-9/0/0 load_5s_percent",
        ),
        ("show system buffers", "588", "N/A", "mbufs current"),
        (
            "show system connections",
            "0      0",
            "-      0",
            "connections tcp4 *.33081 *.* recv_q",
        ),
        ("show snmp statistics", "Packets: 8", "Packets: -", "input Packets"),
        ("show log messages", "[89037]", "[-]", "messages 0 pid"),
        (
            "show system core-dumps",
            "1252383",
            "--",
            "files /var/crash/core.riot.mpc0.1565307741.1716.gz size",
        ),
        ("ping 10.189.5.94 count 5", "ttl=62", "ttl=-", "replies 0 ttl"),
        ("ping 10.189.5.94 count 5", "1.823/", "N/A/", "round_trip min_ms"),
    ],
)
def test_unreported_field(
    runtime: Muninn, command: str, printed: str, replacement: str, path: str
) -> None:
    """Omit unavailable fields without losing the remaining data."""
    output = _capture(command).replace(printed, replacement)
    entry: Any = runtime.parse(_OS, command, output)
    *parents, field = path.split()
    for key in parents:
        entry = entry[int(key) if isinstance(entry, list) else key]
    assert field not in entry


def test_wrapped_empty_replies(runtime: Muninn) -> None:
    """Recognize the captured empty replies with an echo and a trailing prompt."""
    command = "file list filename999"
    missing = _capture(command).rstrip() + ": No such file or directory"
    for cmd, output in [
        (command, missing),
        ("show log messages", "root@vmx> show log messages\n{master}"),
    ]:
        with pytest.raises(EmptyOutputError):
            runtime.parse(_OS, cmd, output + "\r\nroot@vmx>")


def test_unproven_forms(runtime: Muninn) -> None:
    """Limit command lookup to the captured ping and traceroute forms."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            _OS,
            "ping 10.189.5.94 source 10.1.1.1 size 1400 count 5 tos 0 rapid",
            _capture("ping 10.189.5.94 count 5"),
        )
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            _OS,
            "traceroute 10.135.0.2 source 10.1.1.1 no-resolve",
            _capture("traceroute 10.135.0.2 no-resolve"),
        )
