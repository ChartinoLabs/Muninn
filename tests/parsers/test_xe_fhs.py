"""Exercise IOS-XE first-hop security reports beyond the captured values."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_IOSXE = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    folder = _IOSXE / command.replace(" ", "_").replace("/", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "token"),
    [
        ("show device-tracking counters vlan 39", "NS[24009]"),
        ("show device-tracking counters vlan 101", "Silent drop [901]"),
        ("show device-tracking database vlan 70 details", "f8a5.c5eb.44ab"),
        ("show device-tracking policies", "vlan 102"),
        ("show device-tracking events", "Transition from"),
        ("show device-tracking messages", "ARP::REP"),
        ("show ip arp inspection statistics vlan 10", "10 "),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, token: str) -> None:
    """An invalid row must identify the input that failed."""
    raw = _capture(command).replace(token, "BROKEN", 1)
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse("iosxe", command, raw)


@pytest.mark.parametrize("scope", ["vlan 39", "interface TwentyFiveGigE 1/0/42"])
def test_policy_scope(runtime: Muninn, scope: str) -> None:
    """The listing capture only proves the unfiltered form."""
    command = "show device-tracking policies"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", f"{command} {scope}", _capture(command))


def test_duplicate_target(runtime: Muninn) -> None:
    """Reject an exact repeat even when other features share a target."""
    command = "show device-tracking policies"
    raw = _capture(command)
    with pytest.raises(ParseError, match="DT-PROGRAMMATIC"):
        runtime.parse("iosxe", command, raw + "\n" + raw.splitlines()[-1])


def test_feature_state(runtime: Muninn) -> None:
    """Keep unrecognized state words."""
    command = "show device-tracking features"
    raw = _capture(command).replace("READY", "DOWN")
    result = runtime.parse("iosxe", command, raw)
    assert result["features"]["RA guard"]["state"] == "DOWN"


def test_repeated_observations(runtime: Muninn) -> None:
    """Preserve readings of the same binding with different ages."""
    command = "show device-tracking database details"
    raw = _capture("show device-tracking database vlan 70 details").split("\n", 2)[2]
    row = next(line for line in raw.splitlines() if "95s" in line)
    output = raw + "\n" + row.replace("95s", "96s")
    result = runtime.parse("iosxe", command, output)
    entries = result["vlans"]["70"]["100.70.0.42"]
    assert [entry["age"] for entry in entries] == ["95s", "96s"]
    with pytest.raises(ParseError, match="Duplicate binding"):
        runtime.parse("iosxe", command, raw + "\n" + row)


def test_arp_columns(runtime: Muninn) -> None:
    """Distinguish column order, a missing count, and a printed zero."""
    command = "show ip arp inspection statistics vlan 10"
    rows = _capture(command).splitlines()
    rows[2] = "10 12 0 - 4"
    rows[6] = "10 8 7 6 5"
    rows[10] = "10 3 2 1"
    entry = runtime.parse("iosxe", command, "\n".join(rows))["vlans"]["10"]
    assert entry["forwarded"] == 12
    assert entry["dropped"] == 0
    assert "dhcp_drops" not in entry
    assert entry["acl_drops"] == 4
    assert entry["probe_permits"] == 6
    assert entry["ip_validation_failures"] == 2


@pytest.mark.parametrize(
    "command",
    [
        "show device-tracking counters vlan 39",
        "show device-tracking database vlan 70 details",
        "show device-tracking messages",
        "show device-tracking events",
        "show device-tracking features",
        "show device-tracking policies",
        "show device-tracking policy test",
        "show ipv6 nd raguard policy asdf",
        "show ipv6 source-guard policy test1",
        "show ipv6 dhcp guard policy pol1",
        "show ip arp inspection statistics vlan 10",
    ],
)
def test_terminal_output(runtime: Muninn, command: str) -> None:
    """Ignore the prompt and echo only at the boundaries of the report."""
    raw = _capture(command).removeprefix(command + "\n")
    output = f"sw-1# {command}\n{raw}\nsw-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, output) == runtime.parse(
        "iosxe", command, raw
    )
    with pytest.raises(ParseError, match="BAD ROW"):
        runtime.parse("iosxe", command, raw + "\nBAD ROW\nsw-1#")


@pytest.mark.parametrize(
    "command",
    [
        "show device-tracking policy test",
        "show ipv6 nd raguard policy asdf",
        "show ipv6 source-guard policy test1",
        "show ipv6 dhcp guard policy pol1",
    ],
)
def test_absent_target_section(runtime: Muninn, command: str) -> None:
    """A missing target table differs from a printed empty table."""
    raw = _capture(command).split("\nPolicy ")[0]
    assert "targets" not in runtime.parse("iosxe", command, raw)


def test_target_columns(runtime: Muninn) -> None:
    """Preserve wrapped names, full columns, and an absent target range."""
    command = "show device-tracking policies"
    raw = _capture(command).replace("Twe1/0/42 ", "TwentyFiveGigE1/0/42\n", 1)
    raw = raw.replace("test                 ", "p" * 21, 1)
    raw = raw.replace("test1 ", "a-very-long-policy-name\n", 1)
    raw = raw.replace("RA guard         vlan all", "RA guard")
    policies = runtime.parse("iosxe", command, raw)["targets"]["TwentyFiveGigE1/0/42"][
        "policies"
    ]
    assert policies["p" * 21]["Device-tracking"]["target_range"] == "vlan all"
    assert "Source guard" in policies["a-very-long-policy-name"]
    assert policies["asdf"]["RA guard"] == {}


@pytest.mark.parametrize(
    ("token", "replacement"),
    [
        ("test1", "     "),
        ("Source guard", " " * 12),
        ("Twe1/0/42", "Gi1/0/99\nTwe1/0/42"),
    ],
)
def test_missing_target_key(runtime: Muninn, token: str, replacement: str) -> None:
    """A missing policy or truncated target cannot consume a neighboring value."""
    command = "show device-tracking policies"
    raw = _capture(command).replace(token, replacement, 1)
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, raw)


def test_missing_target_type(runtime: Muninn) -> None:
    """A blank type cannot shift a policy into the type column."""
    command = "show device-tracking policies"
    header, _, row, *_ = _capture(command).splitlines()
    row = row.replace("PORT", "    ").replace("test1                ", "p" * 21)
    result = runtime.parse("iosxe", command, header + "\n" + row)
    (target,) = result["targets"].values()
    assert "type" not in target
    assert target["policies"]["p" * 21]["Source guard"]["target_range"] == "vlan all"


def test_policy_placeholders(runtime: Muninn) -> None:
    """Omit missing limits, guard states, and prefix lists."""
    command = "show device-tracking policy test"
    raw = _capture(command).replace("qux", "--").replace("per mac 5", "per mac N/A")
    result = runtime.parse("iosxe", command, raw.replace("enabled", "-"))
    assert result["gleaning"]["Neighbor Discovery"] == {"enabled": True}
    assert result["address_count_per_mac"] == {"IPv6": 1}
    assert "cache_poisoning_guard" not in result


def test_feature_columns(runtime: Muninn) -> None:
    """Long names and missing values leave adjacent columns intact."""
    command = "show device-tracking features"
    raw = _capture(command).replace("DHCP Guard", "Long DHCP Guard Name\n")
    raw = raw.replace("200", "N/A").replace("RA guard          ", "RA guard extension")
    result = runtime.parse("iosxe", command, raw.replace("192   READY", "192"))
    assert result["features"]["Long DHCP Guard Name"] == {"state": "READY"}
    assert result["features"]["RA guard extension"] == {"priority": 192}
    raw = _capture(command).replace("200", "   ").replace("192   READY", "192   --")
    assert runtime.parse("iosxe", command, raw)["features"] == {
        "DHCP Guard": {"state": "READY"},
        "RA guard": {"priority": 192},
    }


def test_counter_placeholders(runtime: Muninn) -> None:
    """Omit missing numbers without masking duplicates or losing other counters."""
    command = "show device-tracking counters vlan 39"
    raw = (
        _capture(command).replace("NS[24009]", "NS[--]").replace("NS  [15]", "NS  [-]")
    )
    raw = raw.replace("Silent drop [19]", "Silent drop [N/A]")
    result = runtime.parse("iosxe", command, raw)
    assert result["received"]["NDP"]["messages"] == {"RS": 72027, "NA": 19}
    drops = result["dropped"]["Device-tracking"]["protocols"]["NDP"]
    assert drops["NS"] == {"reasons": {"Silent drop": 15}}
    assert drops["NA"]["reasons"] == {}
    with pytest.raises(ParseError, match="NS"):
        runtime.parse("iosxe", command, raw.replace("NS[--]", "NS[--] NS[2]", 1))
    with pytest.raises(ParseError, match="reason:"):
        runtime.parse("iosxe", command, raw.replace("Silent drop ", "", 1))
    command = "show device-tracking counters interface Twe1/0/42"
    raw = _capture(command).replace("NAK[3]", "NAK[--]").replace("--[20760]", "--[-]")
    result = runtime.parse("iosxe", command, raw)
    assert result["faults"] == {} and "count" not in result["received"]["ACD&DAD"]


def test_database_columns(runtime: Muninn) -> None:
    """Keep blank fields on either side of a long timer from shifting values."""
    command = "show device-tracking database vlan 70 details"
    raw = _capture(command).replace("Gi1/0/46   ", "TwentyFiveGigE1/0/46\n")
    raw = raw.replace("135s", "    ").replace("no         yes", "           yes")
    raw = raw.replace("5 dynamic", "- dynamic").replace("dynamic  : 9", "dynamic  : --")
    result = runtime.parse("iosxe", command, raw.replace("(  70)", "(   -)"))
    assert "dynamic" not in result and "dynamic" not in result["current_counters"]
    entry = result["vlans"]["70"]["100.70.0.39"][0]
    assert not {"filter", "age", "primary_vlan"} & entry.keys()
    assert entry["state"] == "VERIFY" and entry["in_crimson"] == "yes"
    assert entry["time_left"] == "512 ms try 4(164 s)"


def test_history_placeholders(runtime: Muninn) -> None:
    """Keep history records even when individual fields are unavailable."""
    command = "show device-tracking events"
    raw = _capture(command).replace("SSID 0", "SSID -").replace("CREATING", "--")
    events = runtime.parse("iosxe", command, raw)["events"]
    assert "ssid" not in events[0] and "state" not in events[0]
    assert "from_state" not in events[1] and events[1]["to_state"] == "READY"
    command = "show device-tracking messages"
    raw = (
        _capture(command).replace("VLAN 1,", "VLAN -,").replace("Packet ignored.", "--")
    )
    messages = runtime.parse("iosxe", command, raw)["messages"]
    assert "vlan" not in messages[0] and "status" not in messages[2]


def test_aligned_arp_counts(runtime: Muninn) -> None:
    """Use the column boundaries for missing middle and trailing counts."""
    command = "show ip arp inspection statistics vlan 10"
    rows = _capture(command).splitlines()
    rows[2] = rows[2][:20] + " " * 15 + rows[2][35:50].replace("0", "8")
    result = runtime.parse("iosxe", command, "\n".join(rows[:3]))
    assert result["vlans"]["10"] == {"forwarded": 0, "dhcp_drops": 8}
