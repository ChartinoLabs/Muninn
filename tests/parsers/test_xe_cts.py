"""Check CTS argument dispatch, partial reports, and malformed rows."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(case: str) -> str:
    return (_ROOT / ("show_cts_" + case) / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "prefix"),
    [
        ("interface_summary/001_initializing", "Twe1/0/12"),
        ("role-based_counters/001_groups", "2 "),
        ("sxp_sgt-map_brief/001_groups", "IPv6,SGT:"),
        ("policy-server_details_all/001_servers", "ipv4 address"),
        ("policy-server_statistics_all/001_servers", "http 200"),
        ("server-list/004_dead", "*Server:"),
    ],
)
def test_bad_row(runtime: Muninn, case: str, prefix: str) -> None:
    """A duplicate or unreadable row must not disappear from the table."""
    command = "show cts " + case.split("/")[0].replace("_", " ")
    text = _capture(case)
    row = next(line for line in text.splitlines() if line.strip().startswith(prefix))
    for extra, error in [(row, "Duplicate"), ("bad row", "bad row")]:
        with pytest.raises(ParseError, match=error):
            runtime.parse("iosxe", command, text.replace(row, row + "\n" + extra, 1))


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_no_credentials(runtime: Muninn, os: str) -> None:
    """Recognize only the entire empty reply, with or without command echo."""
    echo = _capture("credentials/001_keystore").splitlines()[0]
    reply = "No CTS credentials exist."
    for text in (reply, f"{echo}\n{reply}", f"R1# {echo}\r\n{reply}\r\nR1#"):
        with pytest.raises(EmptyOutputError):
            runtime.parse(os, echo, text)
        with pytest.raises(ParseError, match="No CTS credentials exist"):
            runtime.parse(os, echo, text + "\nbad row")


def test_partial_statistics(runtime: Muninn) -> None:
    """A down server can omit its counters."""
    text = _capture("policy-server_statistics_all/001_servers")
    partial = text.split("number of request")[0].replace("alive", "waiting for peer")
    for selector in ("active", "name dt-ise"):
        command = f"show cts policy-server statistics {selector}"
        result = runtime.parse("iosxe", command, partial)
        assert result["servers"] == {"dt-ise": {"state": "waiting for peer"}}


def test_filters(runtime: Muninn) -> None:
    """VRF and group selectors do not supply fields absent from CLI output."""
    maps = _capture("sxp_sgt-map_brief/001_groups")
    assert runtime.parse("iosxe", "show cts sxp sgt-map vrf blue brief", maps) == (
        runtime.parse("iosxe", "show cts sxp sgt-map brief", maps)
    )
    binding = _capture("role-based_sgt-map_20.1.1.2/001_vlan")
    command = "show cts role-based sgt-map vrf blue 20.1.1.2"
    assert runtime.parse("iosxe", command, binding)["families"]["IPv4"]["bindings"]
    counters = _capture("role-based_counters/001_groups")
    for selector in ("", " default", " from 2", " from 2 to 0"):
        for family in ("", " ipv4", " ipv6"):
            command = f"show cts role-based counters{selector}{family}"
            assert runtime.parse("iosxe", command, counters)["families"]["IPv4"]


@pytest.mark.parametrize(
    "case",
    [
        "interface_Port-channel2/001_disabled",
        "interface_summary/001_initializing",
        "role-based_counters_from_2_ipv6/001_source",
        "role-based_sgt-map_20.1.1.2/001_vlan",
        "policy-server_details_active/001_active",
        "policy-server_statistics_all/001_servers",
        "sxp_sgt-map_brief/001_groups",
        "server-list/004_dead",
    ],
)
def test_session(runtime: Muninn, case: str) -> None:
    """Ignore a command echo and final prompt only at the edges."""
    command = "show cts " + case.split("/")[0].replace("_", " ")
    text = _capture(case)
    output = f"R1# {command}\n{text}\nR1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, output) == runtime.parse(
        "iosxe", command, text
    )
    with pytest.raises(ParseError, match="R1#"):
        runtime.parse("iosxe", command, text + "\nR1#\nbad row")


def test_partial_credentials(runtime: Muninn) -> None:
    """The status may be present without a device ID."""
    text = _capture("credentials/001_keystore").split(", device-id")[0]
    assert runtime.parse("iosxe", "show cts credentials", "R1#" + text) == {
        "password_status": "defined in keystore"
    }


@pytest.mark.parametrize("separator", ["", "\n" + " " * 31])
def test_summary_columns(runtime: Muninn, separator: str) -> None:
    """Keep blank role, cache, and final columns distinct on full-width rows."""
    name = "FortyGigabitEthernet1/0/12.1024"
    text = _capture("interface_summary/001_initializing")
    text = text.replace("Twe1/0/12".ljust(31), name + separator)
    text = text.replace("unknown    unknown", "           peer-01")
    text = text.replace("invalid  Invalid", "         Invalid", 1).replace(
        "invalid  Invalid", "invalid"
    )
    entries = runtime.parse("iosxe", "show cts interface summary", text)["interfaces"]
    assert entries[name] == {
        "mode": "MANUAL",
        "ifc_state": "INIT",
        "peer_id": "peer-01",
        "critical_authentication": "Invalid",
    }
    assert "critical_authentication" not in entries["TwentyFiveGigE1/0/19"]


def test_full_peer_column(runtime: Muninn) -> None:
    """An eleven-character ID can touch the next value."""
    text = _capture("interface_summary/001_initializing")
    text = text.replace("unknown    invalid", "gateway-1abinvalid", 1)
    text = text.replace(
        "unknown    invalid  Invalid", "remote-gateway-branch-01 invalid"
    )
    data = runtime.parse("iosxe", "show cts interface summary", text)
    entry = data["interfaces"]["TwentyFiveGigE1/0/12"]
    assert entry["peer_id"] == "gateway-1ab" and entry["ifc_cache"] == "invalid"
    entry = data["interfaces"]["TwentyFiveGigE1/0/19"]
    assert entry["peer_id"] == "remote-gateway-branch-01"
    assert entry["ifc_cache"] == "invalid" and "critical_authentication" not in entry


def test_partial_interface(runtime: Muninn) -> None:
    """Keep zero counts and VLAN identifiers beside missing numbers."""
    text = _capture("interface/001_caching").replace("mode:    MANUAL", "mode:    -")
    text = text.replace("success:              0", "success:              --").replace(
        "Group = 60", "Group = -"
    )
    entry = runtime.parse("iosxe", "show cts interface", text)["interfaces"][
        "TenGigabitEthernet0/1/3.30"
    ]
    assert not {"mode", "security_group"} & entry.keys()
    assert "authc success" not in entry["statistics"]
    assert entry["statistics"]["authc reject"] == 0
    text = _capture("interface_GigabitEthernet1_0_1/001_vlans")
    text = text.replace("Index : 1", "Index : --").replace("SGT : 100", "SGT : N/A")
    command = "show cts interface Gi1/0/1"
    entry = runtime.parse("iosxe", command, text)["interfaces"]["GigabitEthernet1/0/1"]
    assert entry["vlan_sgt_map"] == {"1": {"index": 0}, "2": {"sgt": 500}}
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + "|include", text)


def test_missing_counters(runtime: Muninn) -> None:
    """A blank and a dash must not shift the large hardware count."""
    text = _capture("role-based_counters/001_groups")
    text = text.replace("0          2          308", "           -          308")
    cmd = "show cts role-based counters"
    groups = runtime.parse("iosxe", cmd, text)["families"]["IPv4"]["groups"]
    assert groups["*"]["*"] == {
        "sw_denied": 0,
        "hw_permitted": 30802626587,
        "sw_monitor": 0,
        "hw_monitor": 0,
    }
    with pytest.raises(ParseError, match="oops"):
        runtime.parse("iosxe", cmd, text.replace("4794060", "oops"))


def test_partial_summary(runtime: Muninn) -> None:
    """Omit absent PAC data, counters, and idle connection durations."""
    text = (_ROOT / "show_cts/001_summary/input.txt").read_text()
    text = text.replace("PAC-Info:\n    PAC Valid Until: 19:56:32 PDT Sep 6 2020", "")
    text = text.replace("bindings = 3284", "bindings = --", 1).replace(
        "success: 0", "success: -"
    )
    text = text.replace("On ", "Idle ", 1).replace("44:19:54:57 (dd:hr:mm:sec)", "-", 1)
    data = runtime.parse("iosxe", "show cts", "R1#show cts\n" + text)
    assert (
        "pac_valid_until" not in data and "authentication success" not in data["events"]
    )
    assert data["active_bindings"]["IPv4"] == {"active": 3284}
    assert data["sxp_connections"]["connections"]["10.100.123.1"]["192.168.2.24"] == {
        "status": "Idle"
    }
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", "show cts", text.replace("CTS PAC Summary", "bad row"))


def test_missing_server_values(runtime: Muninn) -> None:
    """Missing timers and a missing authority do not discard the server."""
    text = (
        _capture("server-list/004_dead")
        .replace("20 secs", "-- secs")
        .replace("60 mins", "- mins")
    )
    text = text.replace("1 server(s)", "- server(s)").replace(
        "3CB545021D06087F9580164F589F76DB", "-"
    )
    result = runtime.parse("iosxe", "show cts server-list", text)
    assert "server_group_deadtime_seconds" not in result
    group = result["installed_lists"]["CTSServerList1-0001"]
    assert "server_count" not in group
    assert group["servers"]["10.104.187.183"]["1812"] == {
        "marked": True,
        "status": "DEAD",
        "auto_test": "TRUE",
        "keywrap_enable": "FALSE",
    }


def test_policy_placeholders(runtime: Muninn) -> None:
    """Keep response reasons and subsequent settings when values are missing."""
    text = _capture("policy-server_details_active/001_active")
    text = text.replace("10.76.119.179 (reachable)", "N/A")
    details = runtime.parse("iosxe", "show cts policy-server details active", text)
    server = details["servers"]["cts-auto-cls1-ise2.cisco.com"]
    assert "families" not in server and server["port"] == 9063
    text = _capture("policy-server_statistics_all/001_servers").replace(
        "ok                 : 1", "ok                 : --"
    )
    result = runtime.parse("iosxe", "show cts policy-server statistics all", text)
    assert result["servers"]["dt-ise"]["http_responses"]["200"] == {"reason": "ok"}


def test_sxp_instances(runtime: Muninn) -> None:
    """Retain multiple instances of one mapping and reject exact duplicates."""
    text = _capture("sxp_sgt-map/001_ipv4_peer")
    block = text[text.index("IPv4,SGT") : text.index("IPv6,SGT")]
    second = block.replace("Ins Num : 1", "Ins Num : 2").replace("Active", "Idle")
    cmd = "show cts sxp sgt-map"
    result = runtime.parse("iosxe", cmd, text.replace(block, block + second))
    entries = result["mappings"]["IPv4"]["14.1.1.2"]["instances"]
    assert entries["1"]["status"] == "Active" and entries["2"]["status"] == "Idle"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", cmd, text.replace(block, block + block))
    text = (
        text.replace("Ins Num : 1", "Ins Num : -")
        .replace("4>", "-->")
        .replace("Mappings: 2", "Mappings: -")
    )
    result = runtime.parse("iosxe", cmd, text)
    entry = result["mappings"]["IPv4"]["14.1.1.2"]
    assert "sgt" not in entry and "total_mappings" not in result
    assert entry["instances"]["33.1.1.1"]["status"] == "Active"
