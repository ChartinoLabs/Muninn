"""Exercise partial IOS-XE reports using the existing device captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(folder: str) -> str:
    return (Path(__file__).parent / "iosxe" / folder / "input.txt").read_text()


@pytest.mark.parametrize(
    ("folder", "header", "label", "expected"),
    [
        (
            "show_flow_exporter/001_udp",
            "Flow Exporter",
            "TTL",
            {"exporters": {"StealthWatch_Exporter": {"ttl": 255}}},
        ),
        (
            "show_flow_monitor/001_monitors",
            "Flow Monitor",
            "Inactive Timeout",
            {"monitors": {"FLow-1": {"cache": {"inactive_timeout_seconds": 50}}}},
        ),
        (
            "show_monitor_capture/001_control",
            "Status Information",
            "Status :",
            {"captures": {"CAPTURE": {"status": "Inactive"}}},
        ),
        (
            "show_license_usage/001_stack",
            "network-advantage (",
            "Count",
            {
                "license_usage": {
                    "C9300-24 Network Advantage": {
                        "license": "network-advantage",
                        "count": 2,
                    }
                }
            },
        ),
        (
            "show_ptp_clock/001_unknown",
            "PTP CLOCK INFO",
            "Clock Domain",
            {"clock_domain": 0},
        ),
    ],
)
def test_sparse_report(
    runtime: Muninn, folder: str, header: str, label: str, expected: dict
) -> None:
    """A single populated field suffices, but a heading with only blanks does not."""
    lines = _capture(folder).splitlines()
    command = folder.split("/")[0].replace("_", " ")
    heading = next(line for line in lines if line.strip().startswith(header))
    field = next(line for line in lines if line.strip().startswith(label))
    blank = field.partition(":")[0] + ":  "
    assert runtime.parse("iosxe", command, f"{heading}\n{blank}\n{field}") == expected
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, f"{heading}\n{blank}")
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, f"{heading}\n{field}\n{field}")


def test_monitor_without_cache(runtime: Muninn) -> None:
    """A blank record and absent cache do not create empty output keys."""
    raw = _capture("show_flow_monitor/001_monitors").partition("not configured")[0]
    assert runtime.parse("iosxe", "show flow monitor", raw) == {
        "monitors": {"FLow-1": {"description": "User defined"}}
    }


def test_partial_capture_target(runtime: Muninn) -> None:
    """An empty interface leaves the direction available."""
    raw = _capture("show_monitor_capture/001_control").replace("Control Plane", "")
    entry = runtime.parse("iosxe", "show monitor capture", raw)["captures"]["CAPTURE"]
    assert "interface" not in entry
    assert entry["direction"] == "both"


def test_empty_cache(runtime: Muninn) -> None:
    """Keep the cache header and counters when the table has no rows."""
    capture = _capture("show_flow_monitor_fnf_cache/001_table")
    raw = capture.partition("IPV4 SRC ADDR")[0]
    raw = raw.replace(" 3\n", " 0\n").replace(" 11\n", " 8\n")
    result = runtime.parse("iosxe", "show flow monitor fnf cache", raw)
    assert result["flows"] == {}
    assert result["current_entries"] == 0
    assert result["flows_added"] == result["flows_aged"] == 8
    with pytest.raises(ParseError):
        runtime.parse("iosxe", "show flow monitor fnf cache", raw.splitlines()[0])


def test_unused_licenses(runtime: Muninn) -> None:
    """Keep the authorization and load header when usage is explicitly empty."""
    capture = _capture("show_license_usage/001_stack")
    header = capture.partition("network-advantage (")[0]
    report = _capture("show_license_all/002_registered")
    empty = report.split("License Usage")[1].split("Product Information")[0]
    result = runtime.parse("iosxe", "show license usage", header + empty)
    assert result["license_usage"] == {}
    assert result["authorization_status"] == "Not Applicable"
    assert result["load"]["five_seconds_percent"] == 1
    assert result["time_source"].startswith("NTP,")
    with pytest.raises(ParseError):
        runtime.parse("iosxe", "show license usage", header)
