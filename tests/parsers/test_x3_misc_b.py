"""IOS-XE edge cases derived from cable, Call Home, CEF, and cloud captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    directory = command.replace(" ", "_").replace("/", "_")
    base = Path(__file__).parent / "iosxe" / directory
    return next(base.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show cable rpd ipv6",
        "show cable rpd 70b3.1791.4278 spectrum-capture-capabilities",
        "show cable tdr interface Gi1/0/1",
        "show call-home alert-group",
        "show call-home detail",
        "show call-home diagnostic-signature",
        "show call-home events",
        "show call-home mail-server status",
        "show call-home smart-licensing",
        "show call-home statistics",
        "show call-home version",
        "show cce cpdp bindings",
        "show cef interface Vlan1 internal",
        "show cef table consistency-check",
        "show cloud-mgmt compatibility",
        "show cloud-mgmt config updater",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Reject a malformed row even after valid data."""
    with pytest.raises(ParseError, match="ValueError: .*bad-row"):
        runtime.parse("ios-xe", command, _capture(command) + "\nbad-row")


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show cable rpd slot 6 ipv6", "0027.900a.ff68"),
        ("show call-home events", "crash"),
        ("show call-home alert-group", "inventory"),
        ("show cloud-mgmt config updater", "Upload config:"),
    ],
)
def test_duplicate(runtime: Muninn, command: str, marker: str) -> None:
    """Reject repeated identifiers in the same section."""
    output = _capture(command)
    row = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("ios-xe", command, output.replace(row, row + "\n" + row, 1))


def test_down_interface(runtime: Muninn) -> None:
    """Accept a down interface without protocol subblocks."""
    command = "show cef interface Vlan1 internal"
    output = _capture(command).split(" Subblocks:")[0].replace("is up", "is down")
    result = runtime.parse("ios-xe", command, output)
    interface = result["vrfs"]["Default"]["interfaces"]["Vlan1"]
    assert interface["status"] == "down"
    assert "subblocks" not in interface


def test_query_counters(runtime: Muninn) -> None:
    """Keep all four counters distinct and omit a placeholder."""
    command = "show cef table consistency-check"
    output = _capture(command).replace("0/0/0/0", "9/-/7/6", 1)
    result = runtime.parse("ios-xe", command, output)
    assert result["address_families"]["IPv4"]["checkers"]["lc-detect"] == {
        "state": "disabled",
        "queries_sent": 9,
        "queries_checked": 7,
        "queries_iterated": 6,
    }


def test_disabled_updater(runtime: Muninn) -> None:
    """Recognize the whole disabled reply in ShowCloudMgmtConfigUpdater capture 1."""
    command = "show cloud-mgmt config updater"
    reply = "service cloud-mgmt connect is disabled\n"
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xe", command, reply)
    with pytest.raises(ParseError, match="bad-row"):
        runtime.parse("ios-xe", command, _capture(command) + "\nbad-row\n" + reply)


def test_summary_still_skips_unrecognized_lines(runtime: Muninn) -> None:
    """Preserve the released summary's handling of notes and repeated headings."""
    command = "show call-home"
    output = _capture(command)
    extra = "\n<continued>\nbad-row\nAvailable alert groups:\n"
    edited = output.replace("Profiles:", extra + "Profiles:")
    for os in ("ios", "ios-xe"):
        assert runtime.parse(os, command, edited) == runtime.parse(os, command, output)


@pytest.mark.parametrize(
    "port", ["Te1/1/0.12", "TenGigabitEthernet1/1/0.12\n" + " " * 26]
)
def test_sparse_rpd(runtime: Muninn, port: str) -> None:
    """Keep an idle link and distinguish a blank Auth column from a blank IP."""
    command = "show cable rpd ipv6"
    output = _capture(command).replace("Te1/1/0   ", port).replace("online", "idle  ")
    output = output.replace("N/A", "   ", 1).replace("2002::C084:1A", "")
    rpds = runtime.parse("ios-xe", command, output)["rpds"]
    assert rpds["70b3.1791.4266"]["TenGigabitEthernet1/1/0.12"] == {
        "state": "idle",
        "role": "Pri",
        "ha": "Act",
        "ip_address": "2002::C096:103",
    }
    assert "ip_address" not in rpds["70b3.1791.423c"]["TenGigabitEthernet9/1/0"]


def test_spectrum_limit_placeholder(runtime: Muninn) -> None:
    """Omit a missing frequency even when its unit is present."""
    command = "show cable rpd 70b3.1791.4278 spectrum-capture-capabilities"
    output = _capture(command).replace("409600000 Hz", "N/A Hz", 1)
    circuit = runtime.parse("ios-xe", command, output)["sacs"]["0"]
    assert "max_capture_span_hz" not in circuit
    assert circuit["maximum_capture_frequency_hz"] == 409600000


def test_alert_columns(runtime: Muninn) -> None:
    """Keep the description and state in their own columns."""
    command = "show call-home alert-group"
    output = _capture(command).replace("Enable", "      ", 1)
    output = output.replace("Enable  crash and traceback info", "Paused")
    output = output.replace("Enable  diagnostic", "not set diagnostic")
    alerts = runtime.parse("ios-xe", command, output)["alert_groups"]
    assert alerts["configuration"] == {"description": "configuration info"}
    assert alerts["diagnostic"] == {"description": "diagnostic info"}
    assert alerts["crash"] == {"state": "paused"}
    with pytest.raises(ParseError, match="garbage row here"):
        runtime.parse("ios-xe", command, output + "\ngarbage row here")


def test_missing_limits(runtime: Muninn) -> None:
    """Omit settings and profile limits with no numeric value."""
    command = "show call-home detail"
    output = _capture(command).replace("20 message", "N/A message")
    output = output.replace("3145728 Bytes", "-")
    result = runtime.parse("ios-xe", command, output)
    assert "rate_limit_messages_per_minute" not in result["settings"]
    assert "message_size_limit_bytes" not in result["profiles"]["CiscoTAC-1"]


@pytest.mark.parametrize(
    ("suffix", "field"),
    [
        ("diagnostic-signature", "downloading_urls"),
        ("smart-licensing", "destination_urls"),
    ],
)
def test_unconfigured_urls(runtime: Muninn, suffix: str, field: str) -> None:
    """Do not split the unset message into URLs."""
    command = f"show call-home {suffix}"
    output = _capture(command)
    url = output.split("URL(s):")[1].split()[0]
    assert field not in runtime.parse(
        "ios-xe", command, output.replace(url, "Not yet set up")
    )


@pytest.mark.parametrize("profile", ["P" * 32, "P" * 40 + "\n" + " " * 33])
def test_sparse_event(runtime: Muninn, profile: str) -> None:
    """Preserve empty event columns after a long profile name."""
    command = "show call-home events"
    output = _capture(command).replace("CiscoTAC-1".ljust(32), profile, 1)
    output = output.replace("periodic", " " * 14 + "never", 1)
    output = output.replace("debugging", " " * 9, 1)
    output = output.replace("major         pattern", "major         not set")
    profiles = runtime.parse("ios-xe", command, output)["profiles"]
    assert profiles[profile.strip()]["configuration"]["29/31"] == {
        "severity": "normal",
        "last_triggered_time": "never",
    }
    assert profiles["CiscoTAC-1"]["syslog"]["39/41"] == {"severity": "major"}
    assert profiles["CiscoTAC-1"]["crash"]["30/32"] == {"subscription": "normal"}


def test_sparse_statistics(runtime: Muninn) -> None:
    """Read each counter independently when its neighbor is blank."""
    command = "show call-home statistics"
    output = _capture(command).replace(
        "3                    0                    3", "3" + " " * 41 + "3"
    )
    output = output.replace(
        "2                    0                    2", "2                    0"
    )
    failed = runtime.parse("ios-xe", command, output)["statistics"]["Failed"]
    assert failed["totals"] == {"total": 3, "http": 3}
    assert failed["message_types"]["SysLog"] == {"total": 2, "email": 0}


def test_wrapped_cef_interface(runtime: Muninn) -> None:
    """Retain the reported values of a partially configured port."""
    command = "show cef interface TwoGigabitEthernet1/0/36 internal"
    output = _capture(command).replace(" is up", "\n is idle").replace("['0]", "['-]")
    output = output.replace("185(185)", "-(185)").replace("unit 36", "unit N/A")
    output = output.replace("type 1,", "type -,")
    entry = runtime.parse("ios-xe", command, output)["vrfs"]["Default"]["interfaces"][
        "TwoGigabitEthernet1/0/36"
    ]
    assert entry["status"] == "idle"
    assert entry["ifindex_parenthetical"] == 185
    assert entry["interface_type"] == 146
    assert not {
        "if_number_bracketed",
        "ifindex",
        "ifindex_bracketed",
        "slot_unit",
        "fast_switching_type",
    }.intersection(entry)


def test_missing_query_counts(runtime: Muninn) -> None:
    """Do not borrow query counts from the next checker."""
    command = "show cef table consistency-check"
    output = _capture(command).replace(
        "0/0/0/0 queries sent/ignored/checked/iterated", "", 1
    )
    checkers = runtime.parse("ios-xe", command, output)["address_families"]["IPv4"][
        "checkers"
    ]
    assert checkers["lc-detect"] == {"state": "disabled"}
    assert checkers["scan-lc-rp"]["queries_sent"] == 0


def test_missing_expansion_module(runtime: Muninn) -> None:
    """Keep the bootloader status without its version or expansion data."""
    command = "show cloud-mgmt compatibility"
    output = (
        _capture(command)
        .replace("IEM-3500-4MU - Compatible", "")
        .replace("17_18_2r", "-")
    )
    switch = runtime.parse("ios-xe", command, output)["switches"]["1"]
    assert switch == {
        "sku": "IE-3500-8U3X",
        "sku_status": "Compatible",
        "bootloader_status": "Compatible",
    }


def test_updater_placeholders(runtime: Muninn) -> None:
    """Omit a bare timeout placeholder and an absent latest operation."""
    command = "show cloud-mgmt config updater"
    output = _capture(command, "002").replace("300 sec", "--")
    steps = runtime.parse("ios-xe", command, output)["latest_operation"]["steps"]
    assert "retry_timeout_seconds" not in steps["Get presigned url"]
    assert steps["Get presigned url"]["retry_limit"] == 3
    idle = _capture(command, "003").replace("None", "N/A")
    assert "latest_operation" not in runtime.parse("ios-xe", command, idle)


def test_invalid_rpd_address(runtime: Muninn) -> None:
    """Reject garbage in the IP address column."""
    command = "show cable rpd ipv6"
    output = _capture(command).replace("2002::C096:103", "bad-row")
    with pytest.raises(ParseError, match="bad-row"):
        runtime.parse("ios-xe", command, output)


def test_cef_vector_without_switching_state(runtime: Muninn) -> None:
    """A turbo vector can share the prefix of the missing status line."""
    command = "show cef interface TwoGigabitEthernet1/0/36 internal"
    output = _capture(command).replace("IP CEF switching enabled", "")
    vrf = runtime.parse("ios-xe", command, output)["vrfs"]["Default"]
    entry = vrf["interfaces"]["TwoGigabitEthernet1/0/36"]
    assert "ip_cef_switching" not in entry
    assert entry["ip_turbo_vectors"] == ["CEF switching", "Null"]
