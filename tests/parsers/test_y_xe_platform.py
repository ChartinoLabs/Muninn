"""Edge cases for IOS-XE platform and ISSU reports."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "original", "replacement"),
    [
        ("show_hw-programmable_all/001_versions", "R1 ", "R0 "),
        ("show_usb0/001_paths", "777134622", "bad-length"),
        ("show_diagnostic_content_module_1/001_single", "2) Test", "1) Test"),
        (
            "show_diagnostic_content_module_1/001_single",
            "TestFantray --------------------->",
            "garbage",
        ),
        (
            "show_diagnostic_content_module/001_multiple",
            "00:02:30.00 1",
            "00:02:30.00 X",
        ),
        ("show_issu_state_detail/006_activated", "2025-07-01:07:46:58", "bad-time"),
        ("show_issu_state_detail/006_activated", "17.19.01.0.224242", "garbage  row"),
        ("show_issu_state_detail/001_disabled", "SSO Mode", "Standby Online"),
        ("show_issu_rollback-timer/003_lock_only", "Finished", "Failed"),
    ],
)
def test_invalid_row(
    runtime: Muninn, case: str, original: str, replacement: str
) -> None:
    """Report the offending line for malformed rows and duplicate keys."""
    output = _capture(case)
    row = next(line for line in output.splitlines() if original in line)
    changed = row.replace(original, replacement)
    command = case.split("/")[0].replace("_", " ")
    if command == "show usb0":
        command += ":"
    with pytest.raises(ParseError, match=re.escape(changed.strip())):
        runtime.parse("iosxe", command, output.replace(row, changed, 1))


def test_issu_rollback_state(runtime: Muninn) -> None:
    """Preserve unfamiliar states and omit an unavailable time."""
    output = _capture("show_issu_state_detail/002_runversion")
    output = output.replace("automatic", "suspended").replace("00:24:26", "N/A")
    result = runtime.parse("iosxe", "show issu state detail", output)
    assert result["rollback"] == {"state": "suspended"}


def test_switch_port_beacon(runtime: Muninn) -> None:
    """The switch-qualified form shares the port status reply."""
    output = _capture("hw-module_beacon_slot_1_port_1_status/001_off")
    command = "hw-module beacon switch 2 slot 3 port 24 status"
    assert runtime.parse("iosxe", command, output.replace("OFF", "FLASHING BLUE")) == {
        "beacon_status": "FLASHING BLUE"
    }


def test_beacon_echo_and_prompt(runtime: Muninn) -> None:
    """An echo, prompt, or bare label cannot supply the LED state."""
    command = "hw-module beacon slot 1 port 1 status"
    output = _capture("hw-module_beacon_slot_1_port_1_status/001_off")
    reply = f"SW1#{command}\r\n{output}\r\nSW1#"
    assert runtime.parse("iosxe", command, reply) == {"beacon_status": "OFF"}
    with pytest.raises(ParseError, match="BEACON"):
        runtime.parse("iosxe", command, output.replace(" OFF", ""))


def test_sparse_versions(runtime: Muninn) -> None:
    """Each version can be blank independently."""
    output = _capture("show_hw-programmable_all/001_versions")
    output = output.replace("14111801", " " * 8, 1).replace("00010024", "")
    output = output.replace("14011701", "not set").replace("00010023", "")
    slots = runtime.parse("iosxe", "show hw-programmable all", output)["slots"]
    assert slots["R0"] == {"fpga_version": "18102401"}
    assert slots["0"] == {"cpld_version": "19041600"}
    assert slots["1"] == {}


def test_usb_blank_length(runtime: Muninn) -> None:
    """The timestamp still belongs to the file when length is blank."""
    output = _capture("show_usb0/001_paths").replace("32768", " " * 5)
    files = runtime.parse("iosxe", "show usb0:", output)["files"]
    assert files["/vol/usb0/"] == {
        "index": 1,
        "date": "Jan 01 1970 05:30:00.0000000000 +00:00",
    }


@pytest.mark.parametrize("arrow", [">", "\n            ---->"])
def test_diagnostic_name(runtime: Muninn, arrow: str) -> None:
    """Allow the name to reach the arrow or push it to the next line."""
    output = _capture("show_diagnostic_content_module_1/001_single")
    name = "TestFantray" * 3
    output = output.replace("TestFantray --------------------->", name + arrow)
    result = runtime.parse("iosxe", "show diagnostic content module 1", output)
    assert result["modules"]["1"]["tests"]["2"]["name"] == name


def test_sparse_diagnostics(runtime: Muninn) -> None:
    """Omit a missing legend and preserve independent test columns."""
    output = _capture("show_diagnostic_content_module_1/001_single")
    output = (
        output[: output.index("Diagnostics")] + output[output.index("Test Interval") :]
    )
    output = output.replace("*B*N****A", " " * 9, 1).replace(
        "00:01:40.00 1", "00:01:40.00"
    )
    output = output.replace("000 00:01:30.00", " " * 15).replace("*B*N****A", "N/A")
    result = runtime.parse("iosxe", "show diagnostic content module 1", output)
    module = result["modules"]["1"]
    assert "legend" not in module
    assert module["tests"]["2"] == {
        "name": "TestFantray",
        "test_interval": "000 00:01:40.00",
    }
    assert module["tests"]["4"] == {"name": "TestThermal", "threshold": 1}


def test_independent_issu_progress(runtime: Muninn) -> None:
    """Synchronization can be reported without a local lock."""
    output = _capture("show_issu_rollback-timer/001_inactive")
    sync = output[output.index("--- Starting installation") :]
    result = runtime.parse("iosxe", "show issu rollback-timer", sync)
    assert result["installation_state_synchronized"] is True
    assert "local_locks_acquired" not in result


@pytest.mark.parametrize("section", ["local lock", "installation state"])
def test_duplicate_issu_progress(runtime: Muninn, section: str) -> None:
    """Do not collapse repeated progress messages."""
    output = _capture("show_issu_rollback-timer/001_inactive")
    start = output.index(f"--- Starting {section}")
    output = (
        output[:start]
        + output[start : output.index("\n\n", start)]
        + "\n"
        + output[start:]
    )
    with pytest.raises(ParseError, match=f"Starting {section}"):
        runtime.parse("iosxe", "show issu rollback-timer", output)


def test_sparse_issu_tables(runtime: Muninn) -> None:
    """Retain each printed identifier when its value is unavailable."""
    output = _capture("show_issu_state_detail/006_activated")
    output = output.replace("Yes", " " * 3).replace("2025-07-01:07:38:19", "--")
    result = runtime.parse("iosxe", "show issu state detail", output)
    assert result["system_checks"]["Install Boot"] == {}
    assert result["added_images"] == {"17.19.01.0.224242": {}}
    assert result["completed_operations"]["Switchover"] == {}


@pytest.mark.parametrize("gap", [" ", "\n" + " " * 36])
def test_long_issu_image(runtime: Muninn, gap: str) -> None:
    """A long image may wrap before the compatibility column."""
    output = _capture("show_issu_state_detail/006_activated")
    name = "bootflash:cat9k_iosxe.17.19.01.0.224242.SPA.bin"
    output = output.replace(
        "17.19.01.0.224242".ljust(36) + "Yes", name + gap + "Not compatible"
    )
    result = runtime.parse("iosxe", "show issu state detail", output)
    assert result["added_images"] == {name: {"compatible": "Not compatible"}}


def test_unexpected_issu_continuation(runtime: Muninn) -> None:
    """An indented line cannot extend an already complete row."""
    output = _capture("show_issu_state_detail/006_activated")
    output = output.replace("17.19.01.0.224242".ljust(36), "X" * 35 + " ")
    output = output.replace("Operation type:", " " * 36 + "garbage\nOperation type:")
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", "show issu state detail", output)
