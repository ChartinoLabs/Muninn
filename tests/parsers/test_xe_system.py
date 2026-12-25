"""Edge cases based on the IOS-XE system command captures."""

import re
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command", ["show install inactive", "show install uncommitted"]
)
def test_no_packages(runtime: Muninn, command: str) -> None:
    """Only a complete no-package reply counts as empty."""
    output = _capture(command, "002")
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, output)
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"sw# {command}\n{output}\nsw#")
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, output + "\nbroken row")


_COMMANDS = [
    "show install inactive",
    "show install uncommitted",
    "show install version summary",
    "show terminal",
    "show memory statistics",
    "show file descriptors detail",
    "show processes cpu platform",
    "show processes cpu platform sorted",
    "show app-hosting list",
    "show app-hosting detail",
    "show app-hosting resource",
    "show app-hosting infra",
    "show iox-service",
    "show license authorization",
]


@pytest.mark.parametrize("command", _COMMANDS)
def test_console_capture(runtime: Muninn, command: str) -> None:
    """An echo, CRLF, and a closing prompt leave the result unchanged."""
    output = _capture(command)
    body = re.sub(r"^(?:\S+#)?" + command + r"\s*\n", "", output.strip())
    console = f"sw-1# {command}\n{body}\nsw-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, console) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Malformed data after valid rows must surface in the error."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbroken row")


def test_partial_application(runtime: Muninn) -> None:
    """A stopped application may have no resource or device sections."""
    command = "show app-hosting detail"
    output = (
        _capture(command).split("Application\n")[0].replace("RUNNING", "ADMIN DOWN")
    )
    result = runtime.parse("iosxe", command, output)
    assert result["applications"]["guestshell"] == {
        "owner": "iox",
        "state": "ADMIN DOWN",
    }


def test_duplicate_process(runtime: Muninn) -> None:
    """Do not overwrite a process that uses the same PID."""
    command = "show processes cpu platform sorted"
    output = _capture(command, "002")
    with pytest.raises(ParseError, match="chasync"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_iox_unfamiliar_state(runtime: Muninn) -> None:
    """Keep multiword service states and omit placeholder sync times."""
    command = "show iox-service"
    output = (
        _capture(command, "002")
        .replace("Not Running", "Waiting for sync")
        .replace("2021-04-11 20:39:45.140534", "N/A")
    )
    result = runtime.parse("iosxe", command, output)
    assert result["services"]["Sec storage"] == "Waiting for sync"
    assert "last_application_sync_time" not in result


def test_missing_amounts(runtime: Muninn) -> None:
    """A missing quota and count do not affect other resource values."""
    command = "show app-hosting resource"
    output = (
        _capture(command)
        .replace("Quota: 25", "Quota: N/A")
        .replace("Count: 2", "Count: -")
        .replace("Quota: 2048(MB)", "Quota: --")
    )
    result = runtime.parse("iosxe", command, output)
    assert result["memory"] == {"available_mb": 2048}
    assert "vcpu_count" not in result
    assert result["cpu"] == {"available_percent": 25}


def test_repeated_package(runtime: Muninn) -> None:
    """A repeated filename and state must not duplicate an installation."""
    command = "show install inactive"
    output = _capture(command)
    row = next(line for line in output.splitlines() if line.startswith("SMU"))
    repeated = output.replace(row, row + "\n" + row)
    with pytest.raises(ParseError, match="Duplicate package"):
        runtime.parse("iosxe", command, repeated)
    summary = runtime.parse("iosxe", "show install summary", repeated)
    assert list(summary["packages"]["Switch 1 2 3 4"]["SMU"].values()) == [["I", "I"]]


@pytest.mark.parametrize(
    ("command", "case", "marker", "extra"),
    [
        ("show license all", "004", "Overall status:", "  Additional information"),
        ("show install summary", "001", "Filename/Version", "Installation notice"),
        ("show memory", "001", "", "Tracekey : ABC"),
    ],
)
def test_released_reports(
    runtime: Muninn, command: str, case: str, marker: str, extra: str
) -> None:
    """Existing commands still ignore supplementary text."""
    output = _capture(command, case)
    edited = output.replace(marker, marker + "\n" + extra + "\n", 1)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, output
    )


def test_filtered_install_placeholders(runtime: Muninn) -> None:
    """Omit a placeholder timer and keep an unfamiliar state."""
    command = "show install inactive"
    output = _capture(command).replace("timer: inactive", "timer: --")
    result = runtime.parse("iosxe", command, output.replace("SMU   I", "SMU   WAIT"))
    assert "auto_abort_timer" not in result
    assert list(result["packages"]["Switch 1 2 3 4"]["SMU"].values()) == [["WAIT"]]


def test_memory_without_tracekey(runtime: Muninn) -> None:
    """Keep head addresses and validate all rows even without the trace key."""
    command = "show memory statistics"
    output = _capture(command).partition("\n")[2].replace("355116128", "N/A")
    pool = runtime.parse("iosxe", command, output)["pools"]["Processor"]
    assert pool["head"] == "FF86F21010"
    assert "used_bytes" not in pool
    with pytest.raises(ParseError, match="bad pool"):
        runtime.parse("iosxe", command, output + "\nbad pool")


def test_sparse_file(runtime: Muninn) -> None:
    """Missing position and path do not displace open flags or PID."""
    command = "show file descriptors detail"
    output = _capture(command).replace("4096", "--").replace("usb0:-", "")
    entry = runtime.parse("iosxe", command, output)["file_descriptors"]["4"]
    assert "position" not in entry and "path" not in entry
    assert entry["open"] == "0001" and entry["pid"] == 701


def test_terminal_counts_and_timeouts(runtime: Muninn) -> None:
    """Omit missing counts and reject corrupt timeout rows."""
    command = "show terminal"
    output = (
        _capture(command)
        .replace("9600/9600", "N/A/9600")
        .replace("size is 10", "size is -")
    )
    result = runtime.parse("iosxe", command, output)
    assert "baud_rate_tx" not in result and "history_size" not in result
    assert result["baud_rate_rx"] == 9600
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, output.replace("00:00:30", "broken row"))


def test_cpu_placeholders(runtime: Muninn) -> None:
    """Omit missing load, utilization, and process fields independently."""
    command = "show processes cpu platform"
    output = (
        _capture(command)
        .replace("1%/0%", "-/0%")
        .replace(" 2%,", " N/A,")
        .replace("0%      0%      0%  S", "0%      --      0%  IDLE", 1)
        .replace("1863680  init", "--")
    )
    result = runtime.parse("iosxe", command, output)
    assert "load_five_sec" not in result and result["load_five_sec_interrupt"] == 0
    assert "cpu_util_five_sec" not in result["cores"]["0"]
    assert result["processes"]["1"] == {
        "ppid": 0,
        "cpu_five_sec": 0,
        "cpu_five_min": 0,
        "status": "IDLE",
    }


def test_partial_cpu(runtime: Muninn) -> None:
    """An aggregate alone does not imply empty core and process tables."""
    command = "show processes cpu platform sorted"
    output = _capture(command).partition("Core 0:")[0]
    result = runtime.parse("iosxe", command, output)
    assert "cores" not in result and "processes" not in result
    assert result["cpu_util_one_min"] == 44


def test_sparse_ports(runtime: Muninn) -> None:
    """Blank cells and absent bandwidth keep the port type in its column."""
    command = "show app-hosting infra"
    name = "AppGigabitEthernet1/0/1"
    output = (
        _capture(command)
        .replace(name, " " * len(name))
        .replace("10G", "", 1)
        .replace("KR Port - Internal   10G", " " * 21 + "N/A")
    )
    ports = runtime.parse("iosxe", command, output)["application_interface_mapping"]
    assert ports["1"] == {"port_type": "KR Port - Internal"}
    assert ports["2"] == {"interface_name": "AppGigabitEthernet1/0/2"}


@pytest.mark.parametrize("wrapped", [False, True])
def test_long_app_id(runtime: Muninn, wrapped: bool) -> None:
    """State can follow a full ID column or wrap to the next line."""
    command = "show app-hosting list"
    app = "x" * (46 if wrapped else 40)
    gap = "\n" + " " * 41 if wrapped else " "
    output = _capture(command).replace(
        "utd" + " " * 38 + "RUNNING", app + gap + "ADMIN DOWN"
    )
    assert runtime.parse("iosxe", command, output)["applications"] == {
        app: "ADMIN DOWN"
    }


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show app-hosting detail", "Network interfaces"),
        ("show app-hosting list", "utd"),
        ("show install inactive", "IMG   C"),
    ],
)
def test_misaligned_row(runtime: Muninn, command: str, marker: str) -> None:
    """Three arbitrary words are not an aligned table row."""
    output = _capture(command).replace(marker, "bad  data row\n" + marker)
    with pytest.raises(ParseError, match="bad  data row"):
        runtime.parse("iosxe", command, output)


@pytest.mark.parametrize(
    ("command", "cell", "path"),
    [
        ("show memory statistics", "355116128", "pools Processor used_bytes"),
        ("show file descriptors detail", "0001", "file_descriptors 4 open"),
        ("show processes cpu platform", "1863680", "processes 1 size"),
    ],
)
@pytest.mark.parametrize("placeholder", ["--", ""])
def test_blank_columns(
    runtime: Muninn,
    command: str,
    cell: str,
    path: str,
    placeholder: str,
) -> None:
    """A blank or shortened numeric column leaves all other fields in place."""
    output = _capture(command)
    expected = runtime.parse("iosxe", command, output)
    table, key, field = path.split()
    del expected[table][key][field]
    edited = output.replace(cell, placeholder or " " * len(cell), 1)
    assert runtime.parse("iosxe", command, edited) == expected


def test_wrapped_port(runtime: Muninn) -> None:
    """A long interface name can continue with port type on the next line."""
    command = "show app-hosting infra"
    name = "AppGigabitEthernet123/123/123.100"
    output = _capture(command).replace(
        "AppGigabitEthernet1/0/1        ", name + "\n" + " " * 58
    )
    mapping = runtime.parse("iosxe", command, output)["application_interface_mapping"]
    assert mapping["1"] == {
        "interface_name": name,
        "port_type": "KR Port - Internal",
        "bandwidth": "10G",
    }
