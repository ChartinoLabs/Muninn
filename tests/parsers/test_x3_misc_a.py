"""Edge cases for IOS-XE tunnel, wireless, platform, and cable reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show access-tunnel summary",
        "show acm rules",
        "show adjacency tunnel 1 internal",
        "show ap name my_ap_name config general",
        "show call-home profile all",
        "show avc sd-service info summary",
        "show awips status cc16.7e30.2b90",
        "show beacon all",
        "show bfd internal",
        "show cable modem",
        "show cable rpd",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """An unfamiliar row cannot silently disappear from a report."""
    output = _capture(command) + "\nunreadable data row"
    with pytest.raises(ParseError, match="unreadable data row"):
        runtime.parse("iosxe", command, output)


def test_duplicate_tunnel(runtime: Muninn) -> None:
    """Reject a second uptime row for the same interface."""
    command = "show access-tunnel summary"
    output = _capture(command)
    with pytest.raises(ParseError, match="Ac1"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_bfd_down(runtime: Muninn) -> None:
    """Keep a down neighbor even when the remote state is unavailable."""
    command = "show bfd internal"
    output = _capture(command).replace("Up        Up", "N/A       Down")
    result = runtime.parse("iosxe", command, output)
    entry = result["sessions"]["IPv4"]["12.0.0.20"]["GigabitEthernet1/0/21"]
    assert entry == {"ld_rd": "1/1", "state": "Down"}


@pytest.mark.parametrize(
    "suffix",
    [
        "2001:db8::1",
        "cable 2/0/1",
        "rpd 101.115.1.12",
        "rpd id 70b3.1791.4266",
        "rpd name LC9_RPD0_3x6_RACK4",
    ],
)
def test_offline_modem(runtime: Muninn, suffix: str) -> None:
    """Filtered reports can contain offline modems with no power measurement."""
    command = "show cable modem"
    if suffix.startswith("rpd"):
        command += " rpd 70b3.1791.4266"
    rows = _capture(command).splitlines()[:4]
    rows[-1] = rows[-1].replace("w-online(pt)", "offline")
    rows[-1] = rows[-1].replace("15.00", "--").replace("10.00", "--")
    result = runtime.parse("iosxe", f"show cable modem {suffix}", "\n".join(rows))
    modem = result["modems"][rows[-1].split()[0]]
    assert modem["mac_state"] == "offline"
    assert "rx_power_dbmv" not in modem


def test_disabled_avc(runtime: Muninn) -> None:
    """Recognize only the complete disabled reply from the SD-AVC capture."""
    command = "show avc sd-service info summary"
    for reply in ("SD-AVC is disabled", f"R1#{command}\r\nSD-AVC is disabled\r\nR1#"):
        with pytest.raises(EmptyOutputError):
            runtime.parse("iosxe", command, reply)
    with pytest.raises(ParseError, match="unexpected"):
        runtime.parse("iosxe", command, "SD-AVC is disabled unexpected")


@pytest.mark.parametrize(
    ("command", "blank", "key"),
    [
        ("show access-tunnel summary", "0x0000006B", "if_id"),
        ("show access-tunnel summary", "7 days, 09:01:18", "uptime"),
        ("show access-tunnel summary", "4789", "destination_port"),
        ("show cable modem", "15.00", "rx_power_dbmv"),
        ("show cable modem", "   N", "dip"),
        ("show cable modem rpd 70b3.1791.4266", "   N", "dip"),
        ("show cable rpd", "Pri", "role"),
        ("show cable rpd", "LC9_RPD0_3x6_RACK4", "name"),
        ("show awips status cc16.7e30.2b90", "ENABLED", "awips_status"),
        ("show awips status cc16.7e30.2b90", "2960", "alarm_message_count"),
        ("show beacon all", "OFF", "beacon_status"),
        ("show bfd internal", "Up", "rh_rs"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, blank: str, key: str) -> None:
    """Omit only the blank column, keeping the rest of the first entry intact."""
    output = _capture(command)
    expected = runtime.parse("iosxe", command, output)
    entry = expected.get("vrfs", expected.get("sessions", expected))
    while key not in entry:
        entry = next(iter(entry.values()))
    del entry[key]
    edited = output.replace(blank, " " * len(blank), 1)
    assert runtime.parse("iosxe", command, edited) == expected


def test_tunnel_names_within_vrf(runtime: Muninn) -> None:
    """An uptime row cannot disambiguate two VRFs with the same name."""
    command = "show access-tunnel summary"
    output = _capture(command)
    endpoints, uptime = output.split("Name   IfId")
    extra = output.splitlines()[6].replace("0       N/A", "2       N/A")
    endpoints += extra + "\n"
    result = runtime.parse("iosxe", command, endpoints)
    assert result["vrfs"]["0"]["Ac0"] == result["vrfs"]["2"]["Ac0"]
    with pytest.raises(ParseError, match="ambiguous"):
        runtime.parse("iosxe", command, endpoints + "Name   IfId" + uptime)


def test_wrapped_tunnel(runtime: Muninn) -> None:
    """A long interface on its own line still joins across both tables."""
    command = "show access-tunnel summary"
    output = _capture(command).replace("Ac0", "AccessTunnel12345\n")
    result = runtime.parse("iosxe", command, output)
    assert result["vrfs"]["0"]["AccessTunnel12345"]["if_id"] == "0x0000006B"


def test_adjacency_placeholders(runtime: Muninn) -> None:
    """Adjacent counters, pointers, and encapsulation are independent."""
    command = "show adjacency tunnel 1 internal"
    output = _capture(command)
    for value, marker in [
        ("(19)", "(--)"),
        ("1998", "--"),
        ("length 40", "length -"),
        ("0x78EDFF532770", "--"),
        ("dpidx:0", "dpidx:N/A"),
    ]:
        output = output.replace(value, marker)
    output = output.replace("Fixup enabled (0x80000)", "")
    entry = runtime.parse("iosxe", command, output)["adjacencies"]["point2point"][
        "Tunnel1"
    ]
    assert entry["bytes"] == 1581880
    assert len(entry["encapsulation"]) == 80
    assert entry["idb_pointer"] == "0x78EE0541C910"
    assert entry["tunnel_type"] == "IPv6 in IPv6 tunnel"
    assert (
        not {
            "reference_count",
            "packets",
            "encap_length_bytes",
            "hwidb_pointer",
            "tun_qos_dpidx",
        }
        & entry.keys()
    )


def test_bfd_sessions(runtime: Muninn) -> None:
    """Partial discriminators and another family belong to the internal report."""
    command = "show bfd internal"
    output = _capture(command)
    second = output[output.index("IPv4 Sessions") :].replace("IPv4", "IPv6")
    second = second.replace("12.0.0.20", "2001:db8::1").replace("1/1", "1/--")
    sessions = runtime.parse("iosxe", command, output + "\n" + second)["sessions"]
    assert sessions["IPv6"]["2001:db8::1"]["GigabitEthernet1/0/21"]["ld_rd"] == "1/--"
    assert "12.0.0.20" in sessions["IPv4"]


def test_released_bfd_states(runtime: Muninn) -> None:
    """The neighbor command retains its original treatment of state text."""
    output = _capture("show bfd internal").replace("Up        Up", "--        Unknown")
    result = runtime.parse("iosxe", "show bfd neighbors", output)
    entry = result["neighbors"]["12.0.0.20"]["GigabitEthernet1/0/21"]
    assert entry["rh_rs"] == "--"
    assert entry["state"] == "Unknown"


def test_ap_memory_and_domains(runtime: Muninn) -> None:
    """A unit can follow a missing number, and domain rows need radio labels."""
    command = "show ap name my_ap_name config general"
    output = _capture(command).replace("1800192 KB", "-- KB")
    output = output.replace("802.11a:-E", "802.11a:not set").replace("DE  -", "--  -")
    entry = runtime.parse("iosxe", command, output)["access_points"]["my_ap_name"]
    assert "memory_size_kb" not in entry and "ap_country_code" not in entry
    assert "802.11a" not in entry["regulatory_domain_allowed_by_country"]
    with pytest.raises(ParseError, match="bad data"):
        runtime.parse("iosxe", command, output.replace("  802.11a ", "  bad data "))


def test_call_home_severity(runtime: Muninn) -> None:
    """Keep named groups without severity and read wrapped syslog patterns."""
    command = "show call-home profile all"
    pattern = "LINK-" * 6
    output = _capture(command).replace("debug", "--").replace(".* ", pattern + "\n")
    profile = runtime.parse("iosxe", command, output)["profiles"]["CiscoTAC-1"]
    assert profile["alert_groups"]["crash"] == {}
    assert profile["syslog_patterns"][pattern] == {"severity": "major"}
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("iosxe", command, output + "\ngarbage row")


def test_missing_action_and_status(runtime: Muninn) -> None:
    """A placeholder leaves the rest of the rule or service intact."""
    command = "show acm rules"
    output = _capture(command).replace("action skip", "action --", 1)
    rules = runtime.parse("iosxe", command, output)["rules"]
    assert rules["mdt-subscription-mode"]["no update-policy"] == {}
    command = "show avc sd-service info summary"
    output = _capture(command).replace("CONNECTED", "Unknown")
    result = runtime.parse("iosxe", command, output)
    assert (
        "status" not in result and result["active_controller"]["status"] == "Connected"
    )


def test_beacon_echo(runtime: Muninn) -> None:
    """The chassis capture already contains the command echo."""
    command = "show beacon all"
    directory = Path(__file__).parent / "iosxe/show_beacon_all/002_chassis"
    output = f"R1#{command}\n{(directory / 'input.txt').read_text()}\nR1#"
    assert runtime.parse("iosxe", command, output)["slots"]["3"]["is_active"]


def test_invalid_power(runtime: Muninn) -> None:
    """Nonfinite power is not a valid JSON measurement."""
    command = "show cable modem"
    with pytest.raises(ParseError, match="NaN"):
        runtime.parse("iosxe", command, _capture(command).replace("15.00", "NaN"))


@pytest.mark.parametrize("command", ["show cable modem", "show cable rpd"])
def test_invalid_address(runtime: Muninn, command: str) -> None:
    """Hexadecimal letters alone do not form an IP or MAC address."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " bad", _capture(command))
