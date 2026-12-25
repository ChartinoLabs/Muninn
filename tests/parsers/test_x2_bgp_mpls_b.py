"""Check IOS-XE table boundaries, duplicate identifiers, and optional fields."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show system stats",
        "show raw-socket tcp sessions",
        "show raw-socket tcp statistic",
        "show raw-socket tcp sessions local",
        "show snmp mib",
        "show snmp mib ifmib ifindex",
        "show snmp mib bulkstat transfer",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """A malformed row among valid data must surface in the error."""
    lines = _capture(command).splitlines()
    lines.insert(-2 if command == "show snmp mib" else -1, "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, "\n".join(lines))


@pytest.mark.parametrize(
    "command",
    [
        "show raw-socket tcp sessions",
        "show raw-socket tcp statistic",
        "show raw-socket tcp sessions local",
        "show snmp mib ifmib ifindex",
        "show snmp mib bulkstat transfer",
    ],
)
def test_repeated_identifier(runtime: Muninn, command: str) -> None:
    """Repeating the last record must not replace the original."""
    raw = _capture(command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, raw + "\n" + raw.splitlines()[-1])


def test_client_state(runtime: Muninn) -> None:
    """An unfamiliar state and an absent local port can occur together."""
    command = "show raw-socket tcp sessions local"
    raw = _capture(command).replace("DOWN", "PENDING").replace("4000", "N/A")
    result = runtime.parse("iosxe", command, raw)
    client = result["interfaces"]["Loopback7"]["40.1.1.1"]["5000"]
    assert client["state"] == "PENDING"
    assert "local_port" not in client


def test_partial_counters(runtime: Muninn) -> None:
    """Only a missing count is omitted, including in a row with zero counts."""
    command = "show system stats"
    raw = _capture(command).replace("0 read paused", "-- read paused")
    result = runtime.parse("iosxe", command, raw)
    assert "read_paused" not in result["counters"]
    assert result["counters"]["read_pause_cleared"] == 0
    assert result["current_state"]["read_paused"] == "no"


def test_idle_time_without_timeout(runtime: Muninn) -> None:
    """The slash in a timeout placeholder belongs to that cell."""
    command = "show raw-socket tcp sessions"
    raw = _capture(command).replace("/300sec", "/N/A")
    result = runtime.parse("iosxe", command, raw)
    session = result["vrfs"]["utility"]["1"]
    assert session["idle_time"] == "00:02:01"
    assert "timeout_seconds" not in session


def test_transfers(runtime: Muninn) -> None:
    """Different transfers can retain files with the same name."""
    command = "show snmp mib bulkstat transfer"
    raw = _capture(command)
    second = raw.replace("Transfer Name : myTransfer1", "Transfer Name : another")
    result = runtime.parse("iosxe", command, raw + "\n" + second)
    assert result["transfers"]["myTransfer1"] == result["transfers"]["another"]


def test_released_vrf_behavior(runtime: Muninn) -> None:
    """The IPv6 registration must preserve the plain command's row handling."""
    raw = _capture("show vrf ipv6 vrf21").replace("21:1", "auto")
    raw += "\nAdditional output outside the VRF table\n" + raw.splitlines()[-1]
    for os in ("ios", "iosxe"):
        assert (
            runtime.parse(os, "show vrf", raw)["vrfs"]["vrf21"]["default_rd"] == "auto"
        )


@pytest.mark.parametrize(
    ("table", "value"),
    [
        ("sessions", "00:02:01/300sec"),
        ("sessions", "4003"),
        ("sessions local", "4000"),
        ("sessions local", "DOWN"),
        ("statistic", "208"),
        ("statistic", "28"),
        ("statistic", "17"),
    ],
)
def test_blank_tcp_cell(runtime: Muninn, table: str, value: str) -> None:
    """Blank and dashed columns leave neighboring data in the same fields."""
    command = "show raw-socket tcp " + table
    raw = _capture(command)
    blank = raw.replace(value, " " * len(value), 1)
    dashed = raw.replace(value, "-".ljust(len(value)), 1)
    assert runtime.parse("iosxe", command, blank) == runtime.parse(
        "iosxe", command, dashed
    )


def test_tcp_interface_width(runtime: Muninn) -> None:
    """A wrapped or full-width name leaves the TTY intact."""
    command = "show raw-socket tcp sessions local"
    for name in ("Loopback777", "Loopback777\n           "):
        raw = _capture(command).replace("Lo7        ", name, 1)
        clients = runtime.parse("iosxe", command, raw)["interfaces"]
        assert clients["Loopback777"]["40.1.1.1"]["5000"]["tty"] == 49


def test_tcp_vrf_alignment(runtime: Muninn) -> None:
    """A wrapped VRF and an extended interface preserve the socket numbers."""
    command = "show raw-socket tcp sessions"
    name = "a-long-vrf-name-for-utility"
    raw = _capture(command).replace("utility", name + "\n" + " " * 33, 1)
    raw = raw.replace("Se0/2/3", "Loopback1234")
    result = runtime.parse("iosxe", command, raw)
    assert result["vrfs"][name]["0"]["tty"] == 26
    assert result["sockets"]["6"]["interface"] == "Loopback1234"
    assert result["sockets"]["6"]["tty"] == 29


def test_fastpath_placeholders(runtime: Muninn) -> None:
    """Missing descriptor numbers do not hide their epoll counters."""
    command = "show system stats"
    raw = _capture(command).replace("thread: 6", "thread: --")
    raw = raw.replace("mstr_efd 9", "mstr_efd -").replace("rd_efd 10", "rd_efd N/A")
    raw = raw.replace("*Apr 14 18:15:50.475", "unknown")
    result = runtime.parse("iosxe", command, raw)
    assert "syspage_index" not in result
    assert "maximum_mutex_acquire_time_at" not in result
    assert "fd" not in result["file_descriptors"]["mstr_efd"]
    assert result["file_descriptors"]["rd_efd"] == {
        "epoll_add_failed": 0,
        "epoll_del_failed": 0,
    }


def test_mib_header_placeholders(runtime: Muninn) -> None:
    """Missing load and time source leave the other readings intact."""
    command = "show snmp mib"
    raw = _capture(command).replace("24%/0%", "N/A/0%").replace("is NTP,", "is --,")
    result = runtime.parse("iosxe", command, raw)
    assert "time_source" not in result
    assert result["time"] == "17:04:50.878 EST Tue Sep 13 2016"
    assert "five_seconds_percent" not in result["load"]
    assert result["load"]["five_seconds_interrupt_percent"] == 0


def test_blank_ifindex(runtime: Muninn) -> None:
    """Keep the interface when its index column is blank."""
    command = "show snmp mib ifmib ifindex"
    raw = _capture(command).replace("= 36", "=")
    result = runtime.parse("iosxe", command, raw)
    assert result["interfaces"]["GigabitEthernet3/0/28"] == {}


def test_retained_file_fields(runtime: Muninn) -> None:
    """Handle blank cells alongside multiword transfer states."""
    command = "show snmp mib bulkstat transfer"
    raw = _capture(command).replace("63   : Retained", "     : In progress")
    raw = raw.replace("Retry(2 Retry attempt(s) Left)", "")
    transfer = runtime.parse("iosxe", command, raw)["transfers"]["myTransfer1"]
    assert list(transfer["retained_files"].values()) == [
        {"state": "In progress"},
        {"time_left_seconds": 183},
    ]


def test_no_retained_files_section(runtime: Muninn) -> None:
    """Keep the destination when the file listing is absent."""
    command = "show snmp mib bulkstat transfer"
    raw = _capture(command).split("Retained files")[0]
    transfer = runtime.parse("iosxe", command, raw)["transfers"]["myTransfer1"]
    assert set(transfer) == {"primary_url"}
