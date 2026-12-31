"""SmartAX edge cases derived from captured display output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "huawei_smartax"


def _capture(command: str) -> str:
    return next((_ROOT / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command", sorted(p.name.replace("_", " ") for p in _ROOT.iterdir() if p.is_dir())
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Reject unexpected data even after well-formed rows."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("smartax", command, _capture(command) + "\nbad row")


def test_mac_table(runtime: Muninn) -> None:
    """The forwarding table shares the lookup layout and rejects masked duplicates."""
    capture = _capture("display location")
    row = capture.splitlines()[4]
    other = row.replace("aaaa-aaaa-aaaa", "1234-abcd-5678")
    text = capture.replace(row, row + "\n" + other).replace(
        "  Note:", "  Total: 2\n  Note:"
    )
    result = runtime.parse("smartax", "display mac-address", text)
    assert result["total"] == 2
    assert len(result["vlans"]["1"]) == 2
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("smartax", "display mac-address", text.replace(other, row))
    assert runtime.parse(
        "smartax", "display location bbbb-cccc-dddd", capture
    ) == runtime.parse("smartax", "display location", capture)


def test_info_detail(runtime: Muninn) -> None:
    """An SN lookup returns the same detail hierarchy, even without profiles."""
    capture = _capture("display ont info 0 1").split("  Line profile ID")[0]
    capture = capture.replace("online\n", "offline\n")
    command = "display ont info by-sn 8XN7J0FFL8NL6I3W"
    result = runtime.parse("smartax", command, capture)
    assert result == runtime.parse("smartax", "display ont info 0 0 6 2", capture)
    ont = result["ports"]["0/0/6"]["2"]
    assert ont["run_state"] == "offline"
    assert "line_profile" not in ont
    with pytest.raises(ParserNotFoundError):
        runtime.parse("smartax", command + "|include", capture)


def test_states_and_flags(runtime: Muninn) -> None:
    """Unfamiliar states are data, while protect side is a yes/no flag."""
    command = "display ont info 0"
    capture = _capture(command).replace("online   normal", "recovering   normal", 1)
    result = runtime.parse("smartax", command, capture)
    ont = result["ports"]["0/1/0"]["onts"]["0"]
    assert ont["run_state"] == "recovering"
    assert ont["protect_side"] is False
    with pytest.raises(ParseError, match="maybe"):
        runtime.parse(
            "smartax", command, capture.replace("match    no", "match    maybe", 1)
        )


@pytest.mark.parametrize(
    ("command", "value", "unexpected"),
    [
        ("display port info", "no", "sometimes"),
        ("display ont wan-info 0 1 2 0", "No", "sometimes"),
        ("display ont optical-info 0 all", "3.200", "bad-voltage"),
        ("display ont info 0 1", "DBA Profile-ID:5", "DBA Profile-ID:bad-id"),
    ],
)
def test_invalid_values(
    runtime: Muninn, command: str, value: str, unexpected: str
) -> None:
    """Report malformed values within otherwise valid sections."""
    capture = _capture(command).replace(value, unexpected, 1)
    with pytest.raises(ParseError, match=unexpected):
        runtime.parse("smartax", command, capture)


def test_duplicate_mapping(runtime: Muninn) -> None:
    """Mapping indices can repeat under different GEMs, never in the same one."""
    command = "display ont info 0 1 2 3"
    capture = _capture(command)
    duplicate = capture.replace("1       41", "0       41", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("smartax", command, duplicate)


@pytest.mark.parametrize(
    "command", sorted(p.name.replace("_", " ") for p in _ROOT.iterdir() if p.is_dir())
)
def test_terminal_framing(runtime: Muninn, command: str) -> None:
    """Strip prompts only at the boundaries and keep CRLF table alignment."""
    capture = _capture(command)
    framed = f"MA5800(config)#{command}\n{capture}\nMA5800(config)#"
    assert runtime.parse(
        "smartax", command, framed.replace("\n", "\r\n")
    ) == runtime.parse("smartax", command, capture)


@pytest.mark.parametrize(
    ("command", "old", "new", "path"),
    [
        (
            "display board serial-number",
            "123ABC45D6789012",
            "",
            "slots 0 serial_number",
        ),
        ("display temperature", "57C( 134F)", "-C( 134F)", "slots 4 temperature_c"),
        ("display sysman service state", "23 ", "   ", "services telnet port"),
        ("display ont port state 0 1 eth-port", "noloop", "", "onts 1 1 ring_status"),
        ("display ont port state 0 1 eth-port", "1000", "    ", "onts 1 1 speed_mbps"),
        ("display ont optical-info 0 all", "3.200", "     ", "onts 0 voltage_v"),
        ("display ont optical-info 0 all", "171", "", "onts 0 distance_m"),
        ("display ont info 0", "normal", "      ", "ports 0/1/0 onts 0 config_state"),
        (
            "display ont info 0",
            "The boiling consignment budgets.",
            "",
            "ports 0/1/0 onts 0 description",
        ),
        ("display ont info 0", "online: 1", "online: -", "ports 0/1/0 online"),
        (
            "display ont info summary ont",
            "LOSi/LOBi",
            "",
            "ports 0/1/0 onts 0 last_down_cause",
        ),
        (
            "display ont info summary ont",
            "00:00:00 2000-01-01 00:00:00",
            "00:00:00                    ",
            "ports 0/1/0 onts 0 last_down_time",
        ),
        (
            "display ont info summary ont",
            "AB12\n",
            "\n",
            "ports 0/1/0 onts 0 description",
        ),
        (
            "display ont info 0 1",
            "Line profile ID      : 500",
            "",
            "ports 0/0/6 2 line_profile id",
        ),
        (
            "display ont info 0 1 2 3",
            "(HWTC-12AB12AB)",
            "(-)",
            "ports 0/1/1 131 sn_alias",
        ),
        (
            "display ont snmp-profile 0 all",
            "snmp-profile_1",
            "",
            "onts 1 snmp_profile_name",
        ),
        (
            "display ont version summary 0",
            "2        0",
            "         0",
            "access_types GPON HWTC A123-G A1A012A01A012 online",
        ),
        ("display service-port all", "    up ", "       ", "service_ports 5827 state"),
        (
            "display mac-address ont 0 1 2 0",
            "       80",
            "",
            "ports 0/2/6 2 1 805e-0c5c-4277 vlan",
        ),
        (
            "display location aaaa-aaaa-aaaa ont",
            "ETH           1",
            "ETH",
            "ports 0/1/0 0 1 aaaa-aaaa-aaaa vlan",
        ),
        (
            "display version",
            "Uptime is 20 day(s), 23 hour(s), 19 minute(s), 16 second(s)",
            "",
            "uptime",
        ),
    ],
)
def test_missing_field(
    runtime: Muninn, command: str, old: str, new: str, path: str
) -> None:
    """An absent value must leave its neighbors unchanged."""
    capture = _capture(command)
    expected = runtime.parse("smartax", command, capture)
    entry = expected
    *parents, field = path.split()
    for key in parents:
        entry = entry[key]
    del entry[field]
    assert runtime.parse("smartax", command, capture.replace(old, new, 1)) == expected


def test_vlan_rules(runtime: Muninn) -> None:
    """Multiple rules may share a port, but an exact duplicate must fail."""
    command = "display ont port vlan 0 1 byvlan 0"
    text = _capture(command).replace("ETH    4", "ETH    2")
    rules = runtime.parse("smartax", command, text)["ports"]["ETH"]["2"]
    assert [rule["s_vlan"] for rule in rules] == [20, 70]
    row = text.splitlines()[4]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("smartax", command, text.replace(row, row + "\n" + row))


def test_ont_detail_tables(runtime: Muninn) -> None:
    """Reject a bogus port count and retain a mapping without a trailing value."""
    command = "display ont info 0 1"
    text = _capture(command)
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("smartax", command, text.replace("POTS", "bad row\n  POTS"))
    short = text.replace("     -\n    ----", "\n    ----", 1)
    assert short != text
    assert runtime.parse("smartax", command, short) == runtime.parse(
        "smartax", command, text
    )


def test_ont_history_power(runtime: Muninn) -> None:
    """Handle placeholders on one or both sides of a power pair."""
    command = "display ont info summary ont"
    text = (
        _capture(command)
        .replace("-10.12/2.03", "N/A/2.03", 1)
        .replace("-10.12/2.03", "-", 1)
    )
    onts = runtime.parse("smartax", command, text)["ports"]["0/1/0"]["onts"]
    assert "rx_power_dbm" not in onts["0"] and onts["0"]["tx_power_dbm"] == 2.03
    assert "rx_power_dbm" not in onts["1"] and "tx_power_dbm" not in onts["1"]


def test_gemport(runtime: Muninn) -> None:
    """The explanatory note and final traffic table index can be absent."""
    command = "display ont gemport 0 ontid 0"
    rows = _capture(command).splitlines()
    rows[5] = rows[5].removesuffix(" -")
    del rows[7:9]
    ont = runtime.parse("smartax", command, "\n".join(rows))["ports"]["0/0/0"]["5"]
    assert ont["gem_ports"]["126"]["down_pq"] == "adapt"


@pytest.mark.parametrize("gap", ["", "\n" + " " * 58])
def test_full_profile_name(runtime: Muninn, gap: str) -> None:
    """A name can reach the binding count or push it to the next line."""
    command = "display ont-lineprofile gpon all"
    name = "A" * 44
    text = _capture(command).replace("example".ljust(44), name + gap)
    profile = runtime.parse("smartax", command, text)["profiles"]["429"]
    assert profile == {"profile_name": name, "binding_times": 12}


def test_optional_station_name(runtime: Muninn) -> None:
    """A station is identified by MAC even when the SSID name is missing."""
    command = "display ont wlan-status 0 1"
    text = _capture(command).replace("  SSID                            : Test\n", "")
    station = runtime.parse("smartax", command, text)["access_points"]["ONU"][
        "stations"
    ]["1"]["0000-1111-2222"]
    assert "ssid" not in station and station["rssi"] == 0


@pytest.mark.parametrize(
    ("command", "prefix", "placeholder"),
    [
        ("display ont info 0 1 2 3", "ONT IP 0 address", "-"),
        ("display ont capability all", "Number of PQs in T-CONT   0", "-"),
        ("display version", "Program Area A Version", "-"),
    ],
)
def test_duplicate_placeholder(
    runtime: Muninn, command: str, prefix: str, placeholder: str
) -> None:
    """Even an unpopulated value occupies its key."""
    rows = _capture(command).splitlines()
    index = next(i for i, row in enumerate(rows) if row.strip().startswith(prefix))
    rows.insert(index, rows[index].partition(":")[0] + ": " + placeholder)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("smartax", command, "\n".join(rows))


def test_wrapped_description(runtime: Muninn) -> None:
    """Join aligned wrapped text only to the matching ONT."""
    command = "display ont info 0"
    text = _capture(command).replace(
        "The boiling consignment budgets.", "A" * 60 + "\n" + " " * 19 + "suffix"
    )
    ports = runtime.parse("smartax", command, text)["ports"]
    assert ports["0/1/0"]["onts"]["0"]["description"] == "A" * 60 + "suffix"
    assert "description" not in ports["0/1/2"]["onts"]["0"]


def test_full_board_name(runtime: Muninn) -> None:
    """Keep a full board name separate from the adjacent status."""
    command = "display board"
    text = _capture(command).replace("A123ABCD   Normal", "A123ABCDEFGNormal")
    slot = runtime.parse("smartax", command, text)["slots"]["0"]
    assert slot == {"board_name": "A123ABCDEFG", "status": "Normal"}


def test_wrapped_service(runtime: Muninn) -> None:
    """A wrapped service name still owns the following port and state."""
    command = "display sysman service state"
    name = "service" * 8
    text = _capture(command).replace("telnet".ljust(50), name + "\n" + " " * 52)
    assert runtime.parse("smartax", command, text)["services"][name] == {
        "port": 23,
        "state": "disable",
    }


def test_blank_settings(runtime: Muninn) -> None:
    """An empty port value has the same meaning as a dash."""
    command = "display port info"
    text = _capture(command)
    blank = text.replace("bandwidth(kbps)             -", "bandwidth(kbps)")
    assert blank != text
    assert runtime.parse("smartax", command, blank) == runtime.parse(
        "smartax", command, text
    )
