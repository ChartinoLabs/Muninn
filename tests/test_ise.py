"""ISE admin CLI empty replies, stable identities and changing measurements."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

ISE = Path(__file__).parent / "parsers/ise"


@pytest.mark.parametrize(
    ("command", "header"),
    [
        ("show application status ise", "ISE PROCESS NAME  STATE   PROCESS ID\n-----"),
        ("show application version ise", "Cisco Identity Services Engine\n------"),
        ("show version", "Version information of installed applications\n---"),
        ("show ip route", "Destination Gateway Iface\n------   -----   ----"),
        ("show inventory", 'inventory\n NAME: "ISE chassis", DESCR: "ISE chassis"'),
        ("show udi", "SPID:\nVPID:\nSerial:"),
        ("show ports", "ports"),
        ("show ports", "ports\n  process : 173/java\n    tcp:"),
        ("show ntp", "Configured NTP Servers:"),
        ("show ntp", "MS Name/IP address Stratum Poll Reach LastRx Last sample\n===="),
        ("show interface", "GigabitEthernet 0"),
        ("show cdp neighbors", "CDP Neighbor: switch-a"),
        ("show backup history", "Backup history:"),
    ],
)
def test_empty_table(command: str, header: str) -> None:
    """Recognize headings alone but never swallow unrecognized data."""
    runtime = Muninn()
    with pytest.raises(EmptyOutputError):
        runtime.parse("cisco_ise", command, header)
    with pytest.raises(ParseError):
        runtime.parse("ise", command, header + "\nunexpected row")


def test_listeners() -> None:
    """Keep all endpoints across workers regardless of PIDs and order."""
    worker = "process : 18/java\n tcp: :::443, :::443\n"
    other = "process : 21/java\n tcp: , 127.0.0.1:443\n udp: :::443\n"
    for output in (worker + other, other + worker.replace("18/", "95/")):
        assert Muninn().parse("ise", "show ports", output) == {
            "processes": {
                "java": {"tcp": ["127.0.0.1:443", ":::443"], "udp": [":::443"]}
            }
        }


def test_process_states() -> None:
    """A multiword state survives PID changes and omission."""
    for suffix in (" 1234", "   4567", ""):
        output = "Application Server   not running" + suffix
        assert Muninn().parse("ise", "show application status ise", output) == {
            "processes": {"Application Server": {"state": "not running"}}
        }


def test_route_paths() -> None:
    """Preserve different gateways and interfaces for the same destination."""
    raw = "default 192.0.2.1 eth0\ndefault 192.0.2.2 eth0\ndefault 192.0.2.1 eth1"
    result = Muninn().parse("ise", "show ip route", raw)
    assert result["routes"]["default"]["interfaces"] == {
        "eth0": ["192.0.2.1", "192.0.2.2"],
        "eth1": ["192.0.2.1"],
    }


def test_ntp_tracking() -> None:
    """Separate configured names from resolved sources and moving samples."""
    raw = (ISE / "show_ntp/001_vm/input.txt").read_text()
    raw = raw.replace("192.0.2.1", "192.0.2.1\n time.example.org\n 2001:db8::1")
    other = raw.replace("2606us", "500us").replace("0.000315505", "0.000125000")
    runtime = Muninn()
    assert runtime.parse("ise", "show ntp", raw) == runtime.parse(
        "ise", "show ntp", other
    )
    down = other.replace("Normal", "Not synchronised").replace("^*", "^?")
    assert runtime.parse("ise", "show ntp", down) == {
        "servers": ["192.0.2.1", "time.example.org", "2001:db8::1"],
        "leap_status": "Not synchronised",
        "source_selected": False,
    }


def test_patches() -> None:
    """A later patch does not overwrite the application or earlier patches."""
    raw = (ISE / "show_version/002_patched/input.txt").read_text()
    raw += "Cisco Identity Services Engine Patch\n---\nVersion : 5\n"
    assert Muninn().parse("ise", "show version", raw)["application"] == {
        "version": "3.4.0.608",
        "patches": ["2", "5"],
        "patch_count": 2,
    }


def test_latest_backup() -> None:
    """Each repository and backup type has its own latest outcome."""
    raw = (ISE / "show_backup_history/001_reference/input.txt").read_text()
    raw += (
        "Wed Apr  9 01:15:06 UTC 2025: backup b-CFG-250409-0110.tar.gpg"
        " to repository archive: failed\n"
    )
    result = Muninn().parse("ise", "show backup history", raw)
    history = result["repositories"]["archive"]
    assert history["CFG"]["latest_status"] == "failed"
    assert len(history["CFG"]["files"]) == 2
    assert history["OPS"]["latest_status"] == "success"


def test_internal_logging() -> None:
    """Preserve IPv6 destinations and reject partial or malformed settings."""
    raw = (ISE / "show_logging_internal/001_basic/input.txt").read_text()
    runtime = Muninn()
    command = "show logging internal"
    changed = raw.replace("localhost", "2001:db8::1").replace("Enabled", "Disabled")
    assert runtime.parse("ise", command, changed) == {
        "log_server": "2001:db8::1",
        "global_log_level": 6,
        "status": "Disabled",
    }
    for invalid in (raw.replace("6", "unknown"), raw.replace("Enabled", "")):
        with pytest.raises(ParseError):
            runtime.parse("ise", command, invalid)
    with pytest.raises(EmptyOutputError):
        runtime.parse("ise", command, "")
