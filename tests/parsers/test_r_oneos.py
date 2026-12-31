"""OneOS edge cases based on the ntc-templates captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_ROOT = Path(__file__).parent / "oneaccess_oneos"


def _capture(command: str, case: str = "001") -> str:
    return next(
        (_ROOT / command.replace(" ", "_")).glob(f"{case}*/input.txt")
    ).read_text()


def test_down_neighbor() -> None:
    """Keep a dotted AS and a state in place of a prefix count."""
    command = "show ip bgp summary"
    output = _capture(command).replace("14737", "1.101").replace("     28", "     Idle")
    peer = Muninn().parse("oneos", command, output)["summary"]["neighbors"][
        "194.5.163.29"
    ]
    assert peer["remote_as"] == "1.101"
    assert peer["state"] == "Idle"
    assert "prefixes_received" not in peer


@pytest.mark.parametrize(
    "command",
    [
        "show ip vrf brief",
        "show interfaces",
        "show voice voip-call active all",
        "show isdn status all",
        "show policy-interface output",
    ],
)
def test_unreadable_row(command: str) -> None:
    """Keep the offending row in errors even at the end of a block."""
    with pytest.raises(ParseError, match="broken row"):
        Muninn().parse("oneos", command, _capture(command) + "\nbroken row\n")


def test_multiword_status() -> None:
    """A long status can leave just one space before the protocol."""
    command = "show ip interface brief"
    output = _capture(command).replace("administratively down", "operationally blocked")
    entry = Muninn().parse("oneos", command, output)["interfaces"]["Dialer 2"]
    assert entry["status"] == "operationally blocked"
    assert entry["protocol"] == "down"
    assert entry["ok"] is False
    with pytest.raises(ParseError, match="Maybe"):
        Muninn().parse("oneos", command, output.replace("YES", "Maybe", 1))


def test_any_source() -> None:
    """A wildcard after the destination belongs to that address."""
    command = "show ip access-lists"
    output = _capture(command).replace("10.0.0.0", "11.0.0.0")
    rule = Muninn().parse("oneos", command, output)["access_lists"]["GUEST_WIFI_IN"][
        "rules"
    ][0]
    assert rule["source"] == "any"
    assert "source_wildcard" not in rule
    assert rule["destination"] == "11.0.0.0"
    assert rule["destination_wildcard"] == "0.255.255.255"


def test_call_ids() -> None:
    """Both identifiers are necessary when the primary call ID wraps."""
    command = "show voice voip-call any all"
    output = _capture(command)
    calls = Muninn().parse("oneos", command, output)["calls"]
    assert len(calls["9"]) == 3
    assert sum(map(len, calls.values())) == 100
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("oneos", command, output + output)


def test_idle_port() -> None:
    """Port state remains useful without call or channel statistics."""
    command = "show voice voice-port pri all"
    output = _capture(command).split("Channel(s) used")[0]
    entry = Muninn().parse("oneos", command, output)["ports"]["5/0"]
    assert "outgoing" not in entry
    assert "channels_used" not in entry


@pytest.mark.parametrize(
    "reply", ["No SFP module present", "SFP 1/0:\n   No Inventory data available"]
)
def test_empty_inventory(reply: str) -> None:
    """Recognize both empty SFP replies."""
    with pytest.raises(EmptyOutputError):
        Muninn().parse("oneos", "show transceiver equipment", reply)


def test_no_isdn_calls() -> None:
    """An empty ISDN table has an explicit no-calls message."""
    command = "show isdn active"
    rows = _capture(command).splitlines()
    output = "\n".join([*rows[:6], "no isdn active calls...", rows[-1]])
    with pytest.raises(EmptyOutputError):
        Muninn().parse("oneos", command, output)


@pytest.mark.parametrize(
    "command", sorted(p.name.replace("_", " ") for p in _ROOT.iterdir() if p.is_dir())
)
def test_prompt_boundaries(command: str) -> None:
    """Only the echoed command and terminal prompt may be stripped."""
    output = _capture(command)
    wrapped = f"edge# {command}\n{output}\nedge#".replace("\n", "\r\n")
    parser = Muninn()
    assert parser.parse("oneos", command, wrapped) == parser.parse(
        "oneos", command, output
    )
    with pytest.raises(ParseError, match="broken row"):
        parser.parse("oneos", command, output + "\n    broken row\nedge#")


def test_prompted_empty_reply() -> None:
    """A terminal prompt does not turn a no-data reply into a parser failure."""
    command = "show transceiver equipment"
    with pytest.raises(EmptyOutputError):
        Muninn().parse("oneos", command, f"R# {command}\nNo SFP module present\nR#")


def test_vrf_columns() -> None:
    """Keep a wrapped name and a full-width name separate from member interfaces."""
    command = "show ip vrf brief"
    name = "CORPORATE_INTERNET_0001_EXTENSION"
    output = (
        _capture(command)
        .replace("INTERNET", name + "\n")
        .replace("TEST                              3", name + "_2 3")
    )
    vrfs = Muninn().parse("oneos", command, output)["vrfs"]
    assert vrfs[name]["interfaces"] == [
        "Dialer 2",
        "Dialer 3",
        "Loopback 777",
        "Bvi 10",
    ]
    assert vrfs[name + "_2"] == {"vrf_id": 3}


def test_partial_peer() -> None:
    """A blank counter or uptime must not consume another column."""
    command = "show ip bgp summary"
    output = (
        _capture(command)
        .replace("13360", "     ")
        .replace("4d05h57m       28", "               Admin Idle")
    )
    peer = Muninn().parse("oneos", command, output)["summary"]["neighbors"][
        "194.5.163.29"
    ]
    assert peer["state"] == "Admin Idle"
    assert "up_down" not in peer and "messages_received" not in peer
    assert peer["messages_sent"] == 12237


def test_interface_columns() -> None:
    """Keep the protocol and description under their own headings."""
    command = "show ip interface brief"
    output = _capture(command).replace("up      ***", "        ***", 1)
    output = output.replace(
        "GigabitEthernet 0/1", "LongGigabitEthernetName 0/1\n                     "
    )
    entries = Muninn().parse("oneos", command, output)["interfaces"]
    assert "protocol" not in entries["GigabitEthernet 0/0"]
    assert entries["GigabitEthernet 0/0"]["description"].startswith("*** PBXPLUG")
    assert entries["LongGigabitEthernetName 0/1"]["protocol"] == "up"


def test_sntp_columns() -> None:
    """An unscoped server can still have an authentication failure count."""
    command = "show sntp"
    output = (
        _capture(command, "002")
        .replace("Default", "       ", 1)
        .replace("00:00:20", "never")
    )
    data = Muninn().parse("oneos", command, output)
    assert data["servers"]["101.208.220.147"]["failed_auth_packets"] == 0
    assert data["vrfs"]["Default"]["101.208.220.19"]["last"] == "never"


def test_tacacs_columns() -> None:
    """An absent secret or interface must not absorb an adjacent value."""
    command = "show tacacs-server"
    output = _capture(command, "002")
    secret = output.splitlines()[3].split()[2]
    output = output.replace(secret, " " * len(secret), 1).replace(
        "loopback 1", " " * 10, 2
    )
    entries = Muninn().parse("oneos", command, output)["vrfs"]["Default-Router"]
    assert entries["1.1.1.1"] == {"port": 49}
    assert entries["2.2.2.2"] == {"port": 49, "secret_key": secret}


def test_blank_called_number() -> None:
    """A missing destination must not move the calling number."""
    command = "show isdn active"
    output = (
        _capture(command)
        .replace("027239004", " " * 9, 1)
        .replace("15241987", " " * 8, 1)
    )
    calls = Muninn().parse("oneos", command, output)["calls"]
    assert calls["284"]["calling_number"] == "38719004"
    assert "called_number" not in calls["284"]
    assert "calling_number" not in calls["839"]
    assert calls["839"]["called_number"] == "32472111"


def test_idle_logical_port() -> None:
    """The last state can be absent on an idle port."""
    command = "show voice voice-port all"
    output = _capture(command).replace("(vp-state : noShutdown)", "", 1)
    entry = Muninn().parse("oneos", command, output)["ports"]["0"]
    assert entry["if_state"] == "noShutdown"
    assert "vp_state" not in entry
    output = output.replace("  vp-state : noShutdown", "")
    pots = Muninn().parse("oneos", command, output)["ports"]["3"]
    assert pots == {"lp": 0, "sense": "POTS [FXS]"}


def test_helper_sections() -> None:
    """Forwarded protocol lines may be absent."""
    command = "show helpers"
    output = _capture(command)
    result = Muninn().parse("oneos", command, output[output.index("Bvi") :])
    assert "forward_protocols" not in result


def test_duplicate_stack_column() -> None:
    """Two address columns cannot share a key."""
    command = "show system secure-crashlog"
    output = _capture(command, "003").replace("Stacked", "Current")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("oneos", command, output)


@pytest.mark.parametrize(
    ("command", "case", "old", "new", "path"),
    [
        ("ls", "001", "15896363", "-", "files|OneOs|size"),
        ("show cellular-radio equipment", "002", "SIM present", "-", "sim|slots|1"),
        (
            "show helpers",
            "001",
            "0 broadcasts",
            "- broadcasts",
            "interfaces|Bvi 1|broadcasts_forwarded",
        ),
        (
            "show interfaces",
            "001",
            "VLAN ID 10",
            "VLAN ID -",
            "interfaces|FastEthernet 1/0.10|vlan_id",
        ),
        (
            "show interfaces",
            "001",
            "504776/397392",
            "504776/N/A",
            "interfaces|GigabitEthernet 0/0|mean_output_bps",
        ),
        (
            "show ip prefix-list",
            "001",
            "le 32",
            "le -",
            "protocols|RIP|DENY-BGP|entries|5|le",
        ),
        ("show ip ssh", "001", "4096", "-", "key_fingerprint|bits"),
        (
            "show ip vrf brief",
            "001",
            "1                         FastEthernet",
            "-                         FastEthernet",
            "vrfs|MODEM|vrf_id",
        ),
        ("show isdn led-status", "001", "1/1 ep", "-/1 ep", "registered_endpoints"),
        (
            "show isdn status all",
            "002",
            "BChan= 5",
            "BChan= -",
            "lines|5/0|calls|284|b_channel",
        ),
        ("show memory", "001", "46 847", "--", "areas|Dynamic total|used_kbytes"),
        (
            "show memory",
            "002",
            "13.3%",
            "--",
            "partitions|Shared Partition|areas|Shared Pool|used_percent",
        ),
        (
            "show reboot counters",
            "001",
            ": 33",
            ": --",
            "counters|Power Fail detection",
        ),
        ("show soft-file info", "001", "13852345", "-", "file_size"),
        ("show system hardware", "001", "1000MHz", "-MHz", "frequencies_mhz|Core"),
        (
            "show system secure-crashlog",
            "002",
            "38710060 ticks",
            "- ticks",
            "uptime_ticks",
        ),
        ("show system status", "002", "61.0 %", "- %", "cores|0|last_second_percent"),
        (
            "show system status",
            "004",
            "65.75 C",
            "- C",
            "temperatures|CPU|temperature_c",
        ),
        (
            "show transceiver equipment",
            "001",
            "20995 nm",
            "- nm",
            "interfaces|SFP 1/0|wavelength_nm",
        ),
        (
            "show transceiver equipment",
            "001",
            "85.0 C",
            "- C",
            "interfaces|SFP 1/0|temperature_limits_c|high_alarm",
        ),
        (
            "show voice dial-peer voice voip all",
            "001",
            "71441",
            "-",
            "dial_peers|0|statistics|Outgoing Calls|counters|Outgoing Calls",
        ),
        (
            "show voice dial-peer voice voip all",
            "001",
            "314464",
            "--",
            "dial_peers|0|frame_error_rate|total",
        ),
        (
            "show voice sip-gateway",
            "001",
            "[1/1]",
            "[-/1]",
            "registrars|blabla:5060|registered_endpoints",
        ),
        (
            "show voice voice-port pri all",
            "001",
            "calls\t\t\t\t0",
            "calls\t\t\t\t-",
            "ports|5/0|outgoing|Outgoing calls",
        ),
        (
            "show voice voice-port pri all histo",
            "001",
            "0/30",
            "-/30",
            "ports|5/0|max_channels_used",
        ),
        (
            "show voice voip-call any all",
            "001",
            "cause :(16)",
            "cause :(-)",
            "calls|9|44|cause_code",
        ),
    ],
)
def test_unavailable_value(
    command: str, case: str, old: str, new: str, path: str
) -> None:
    """Only the field with a placeholder should disappear."""
    output = _capture(command, case)
    parser = Muninn()
    expected = parser.parse("oneos", command, output)
    *parents, key = path.split("|")
    section = expected
    for parent in parents:
        section = section[parent]
    del section[key]
    assert parser.parse("oneos", command, output.replace(old, new, 1)) == expected


def test_queue_placeholders() -> None:
    """Keep the other half of each threshold pair."""
    command = "show policy-interface output"
    output = _capture(command).replace("0/50", "-/50", 1).replace("48/60", "-/60", 1)
    policy = Muninn().parse("oneos", command, output)["interfaces"]["FastEthernet 1/0"][
        "L3VPN_SHARED_VLAN_SHAPE_CE_OUT"
    ]
    classes = policy["output_queuing"]["CLASS_ANY"]["service_policies"][
        "L3VPN_SHARED_QOS_CE_OUT"
    ]
    assert "queue_length" not in classes["REAL-TIME"]
    assert classes["REAL-TIME"]["queue_limit"] == 50
    first = next(entry for entry in classes.values() if "dscp" in entry)
    assert "min_threshold" not in first["dscp"]["6"]
    assert first["dscp"]["6"]["max_threshold"] == 60


def test_long_sntp_source() -> None:
    """A wrapped source leaves the Last column empty for an idle server."""
    command = "show sntp"
    output = _capture(command, "002").replace(
        "Loopback 1", "LongGigabitEthernet 0/1.101\n"
    )
    servers = Muninn().parse("oneos", command, output)["vrfs"]["Default"]
    assert "last" not in servers["101.208.220.147"]
    assert servers["101.208.220.19"]["last"] == "00:00:20"


def test_transceiver_threshold_unit() -> None:
    """Reject an inconsistent unit instead of reporting a false temperature."""
    command = "show transceiver equipment"
    output = _capture(command).replace("85.0 C", "85.0 V")
    with pytest.raises(ParseError, match="85.0 V"):
        Muninn().parse("oneos", command, output)


def test_empty_peer_table() -> None:
    """Zero neighbors is an explicit count."""
    command = "show ip bgp summary"
    rows = _capture(command).splitlines()
    output = "\n".join([*rows[:5], rows[-1].replace("1", "0")])
    summary = Muninn().parse("oneos", command, output)["summary"]
    assert summary["neighbors"] == {}
    assert summary["total_neighbors"] == 0
