"""Check IOS-XE wireless parsers against variations of captured output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "case",
    [
        "show_wireless_management_trustpoint/001_certificate",
        "show_wireless_multicast/002_unicast",
        "show_wireless_profile_flex_summary/001_profiles",
        "show_wireless_tag_site_summary/001_tags",
        "show_wireless_stats_mobility/001_events",
        "show_wlan_id_17_client_stats/001_clients",
        "show_wlan_all/002_mac_filter",
    ],
)
def test_invalid_rows(runtime: Muninn, case: str) -> None:
    """Identify the unreadable row even after valid data."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, _capture(case) + "\nbad row")


@pytest.mark.parametrize(
    ("case", "duplicate"),
    [
        ("show_wireless_profile_flex_summary/001_profiles", "myflexp2"),
        (
            "show_wireless_management_trustpoint/002_unconfigured",
            "Trustpoint Name : second",
        ),
        ("show_wlan_all/003_radio_bands", "Accounting list name : second"),
        ("show_wireless_stats_mobility/001_events", "IPC failure : 5"),
        ("show_wlan_id_17_client_stats/001_clients", "Unknown : 1"),
    ],
)
def test_repeated_key(runtime: Muninn, case: str, duplicate: str) -> None:
    """A repeated name or counter within a group cannot overwrite a value."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError, match=duplicate):
        runtime.parse("iosxe", command, _capture(case) + "\n" + duplicate)


def test_duplicate_wlan(runtime: Muninn) -> None:
    """Reject repeated identifiers even with different profile names."""
    output = _capture("show_wlan_all/001_multiple")
    with pytest.raises(ParseError, match="Identifier.*17"):
        runtime.parse("iosxe", "show wlan all", output.replace(": 19\n", ": 17\n"))


def test_radio_state(runtime: Muninn) -> None:
    """Keep an unfamiliar radio state and omit a placeholder timer."""
    output = _capture("show_wlan_all/003_radio_bands")
    output = output.replace(": UP\n", ": Down (administrative)\n")
    output = output.replace(": 1000\n", ": N/A\n")
    entry = runtime.parse("iosxe", "show wlan all", output)["wlans"]["21"]
    assert entry["operational_state_of_radio_bands"]["5ghz"]["state"] == (
        "Down (administrative)"
    )
    assert "cckm_tsf_tolerance_ms" not in entry["security"]


def test_client_counters(runtime: Muninn) -> None:
    """Read new reasons and preserve a state with a zero count."""
    output = _capture("show_wlan_id_17_client_stats/001_clients")
    output = output.replace("Mobility ", "Waiting ", 1).replace(": 7\n", ": --\n", 1)
    output = output.replace("Due to SSID change", "New reason, pending")
    stats = runtime.parse("iosxe", "show wlan id 17 client stats", output)["wlans"][
        "17"
    ]
    assert stats["current_client_state_statistics"]["Waiting"] == 0
    assert "Authenticating" not in stats["current_client_state_statistics"]
    assert stats["total_client_delete_reasons"]["New reason, pending"] == 163


def test_client_command_echo(runtime: Muninn) -> None:
    """Strip a prompt and numeric command echo before reading the profile."""
    command = "show wlan id 17 client stats"
    output = _capture("show_wlan_id_17_client_stats/001_clients")
    wrapped = f"wlc-01#{command}\n{output}\nwlc-01#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize(("length", "gap"), [(34, ""), (42, "\n" + " " * 34)])
def test_full_profile_column(runtime: Muninn, length: int, gap: str) -> None:
    """Keep a full name separate from the adjacent or wrapped description."""
    output = _capture("show_wireless_profile_flex_summary/001_profiles")
    name = "x" * length
    output = output.replace("myflexp1".ljust(34), name + gap)
    profiles = runtime.parse("iosxe", "show wireless profile flex summary", output)
    assert profiles["flex_profiles"][name] == {"description": "My first profile"}
    assert profiles["flex_profiles"]["myflexp2"] == {}


def test_site_table_without_count(runtime: Muninn) -> None:
    """Read the header offsets even with indentation and no count line."""
    output = _capture("show_wireless_tag_site_summary/001_tags")
    rows = output.split("Number of Site Tags: 7")[1].splitlines()
    output = "\n".join("  " + row for row in rows)
    result = runtime.parse("iosxe", "show wireless tag site summary", output)
    assert "number_of_site_tags" not in result
    assert result["site_tags"]["sometag"]["description"] == "Some description"


@pytest.mark.parametrize("row", ["garbage", " " * 34 + "bad row"])
def test_invalid_tag(runtime: Muninn, row: str) -> None:
    """Flag surplus tags and descriptions with no name on their own row."""
    output = _capture("show_wireless_tag_site_summary/001_tags")
    with pytest.raises(ParseError, match=row.strip()):
        runtime.parse("iosxe", "show wireless tag site summary", output + "\n" + row)


def test_duplicate_multicast(runtime: Muninn) -> None:
    """A placeholder cannot hide a repeated label."""
    output = _capture("show_wireless_multicast/001_multicast")
    with pytest.raises(ParseError, match="Multicast"):
        runtime.parse("iosxe", "show wireless multicast", "Multicast : --\n" + output)


@pytest.mark.parametrize(
    ("before", "duplicate"),
    [
        ("      Slot", "      Slot : --"),
        ("            SAE ", "            SAE : -"),
        ("        WPA3", "        Auth Key Management"),
        ("Band Select", "Security\n    FT Support : --"),
    ],
)
def test_duplicate_wlan_setting(runtime: Muninn, before: str, duplicate: str) -> None:
    """Check repeated keys and sections before omitting empty values."""
    output = _capture("show_wlan_all/003_radio_bands")
    output = output.replace(before, duplicate + "\n" + before, 1)
    with pytest.raises(ParseError, match=duplicate.strip().split()[0]):
        runtime.parse("iosxe", "show wlan all", output)
