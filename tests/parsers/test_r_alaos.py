"""Check OmniSwitch edge cases by varying captured CLI output."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_ROOT = Path(__file__).parent / "alcatel_aos"
_MAC = "aa:aa:aa:aa:aa:aa"


def _capture(command: str, case: str = "001") -> str:
    return next(
        (_ROOT / command.replace(" ", "_")).glob(f"{case}_*/input.txt")
    ).read_text()


@pytest.mark.parametrize("capture", sorted(_ROOT.glob("*/*/input.txt")))
def test_unreadable_row(runtime: Muninn, capture: Path) -> None:
    """A malformed row after valid data must surface in the error."""
    command = capture.parent.parent.name.replace("_", " ")
    output = capture.read_text()
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("omniswitch", command, output + "\nunreadable row\n")


def test_mac_keys(runtime: Muninn) -> None:
    """Allow a MAC on other ports and VLANs, rejecting an exact duplicate."""
    command = "show mac-address-table"
    output = _capture(command)
    row = next(line for line in output.splitlines() if _MAC in line)
    extra = row.replace("1/1 ", "1/2 ")
    other = row.replace("* 1 ", "* 2 ")
    expanded = output.replace(row, "\n".join([row, extra, other]))
    entries = runtime.parse("omniswitch", command, expanded)["entries"]
    assert set(entries["1"][_MAC]) == {"1/1", "1/2"}
    assert entries["2"][_MAC]["1/1"]["flag"] == "address not valid"
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("omniswitch", command, output.replace(row, row + "\n" + row))


@pytest.mark.parametrize(
    ("marker", "meaning"), [("*", "Duplicate Static"), ("#", "Pseudo Static")]
)
def test_security_legend(runtime: Muninn, marker: str, meaning: str) -> None:
    """Interpret each address marker using the legend for that port."""
    command = "show port-security"
    output = _capture(command).replace(_MAC, marker + _MAC)
    ports = runtime.parse("omniswitch", command, output)["ports"]
    assert ports["1/11"]["mac_addresses"][_MAC]["10"]["flag"] == meaning


def test_domain_flag(runtime: Muninn) -> None:
    """A marker in the MAC column also has a printed meaning."""
    command = "show mac-address-table"
    output = _capture(command, "002").replace(_MAC, "& " + _MAC)
    entries = runtime.parse("omniswitch", command, output)["entries"]
    assert entries["1"][_MAC]["1/1/1"]["flag"] == "duplicate static address"


def test_member_states(runtime: Muninn) -> None:
    """Allow new state words while checking the primary indicator."""
    command = "show linkagg port"
    output = _capture(command).replace("ATTACHED", "SUSPENDED").replace("UP", "DOWN")
    member = runtime.parse("omniswitch", command, output)["ports"]["1/1"]
    assert member["status"] == "SUSPENDED"
    assert member["link"] == "DOWN"
    with pytest.raises(ParseError, match="MAYBE"):
        runtime.parse("omniswitch", command, output.replace("YES", "MAYBE"))


def test_paired_counters(runtime: Muninn) -> None:
    """An invalid second counter should identify the whole row."""
    command = "show interfaces ethernet"
    output = _capture(command).replace("62119123", "invalid")
    with pytest.raises(ParseError, match=r"Bytes Received.*Unicast Frames.*invalid"):
        runtime.parse("omniswitch", command, output)


def test_remote_ports(runtime: Muninn) -> None:
    """Two neighbors on one chassis may advertise different port IDs."""
    command = "show lldp remote-system"
    output = _capture(command, "002").replace("bb:bb:bb:bb:bb:bb", _MAC)
    neighbors = runtime.parse("omniswitch", command, output)["neighbors"]
    assert set(neighbors["1/1/3"][_MAC]) == {"Vlan_1_things", "Vlan_2_more_things"}


@pytest.mark.parametrize("capture", sorted(_ROOT.glob("*/*/input.txt")))
def test_terminal_output(runtime: Muninn, capture: Path) -> None:
    """Only strip command echoes and prompts at the boundaries."""
    command = capture.parent.parent.name.replace("_", " ")
    output = capture.read_text()
    wrapped = f"switch -> {command}\n{output}\nswitch ->".replace("\n", "\r\n")
    assert runtime.parse("omniswitch", command, wrapped) == runtime.parse(
        "omniswitch", command, output
    )


def test_empty_security_reply(runtime: Muninn) -> None:
    """A prompt around the no-entry capture preserves the exception type."""
    reply = "No Port Security is configured in the system.\n\n"
    with pytest.raises(EmptyOutputError) as exc:
        runtime.parse(
            "omniswitch", "show port-security", f"sw# show port-security\n{reply}sw#"
        )
    assert type(exc.value) is EmptyOutputError


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        ("show interfaces alias", "001", "0"),
        ("show interfaces port", "001", '"Hello"'),
        ("show interfaces status", "001", "1000"),
        ("show interfaces status", "002", "dis"),
        ("show linkagg alias", "001", "ENABLED"),
        ("show linkagg port", "001", "YES"),
        ("show mac-address-table", "001", "permanent"),
        ("show port-security", "001", "STATIC"),
        ("show vlan", "001", "off"),
        ("show vlan", "002", "1500"),
        ("show vlan port", "001", "inactive"),
    ],
)
def test_blank_column(runtime: Muninn, command: str, case: str, value: str) -> None:
    """A blank cell has the same meaning as a dash in that position."""
    output = _capture(command, case)
    blank = output.replace(value, " " * len(value), 1)
    marker = output.replace(value, "-".ljust(len(value)), 1)
    assert blank != output
    assert runtime.parse("omniswitch", command, blank) == runtime.parse(
        "omniswitch", command, marker
    )


def test_wrapped_names(runtime: Muninn) -> None:
    """Keep the continuation of a quoted alias and an aligned aggregate name."""
    command = "show interfaces alias"
    output = _capture(command).replace("This is an example", "a" * 28 + "\nuplink")
    output = output.replace('"This"', '"   "')
    interfaces = runtime.parse("omniswitch", command, output)["interfaces"]
    assert interfaces["1/1/1"]["alias"] == "a" * 28 + "uplink"
    assert "alias" not in interfaces["2/1/11"]
    command = "show linkagg alias"
    output = _capture(command).replace("on Mon", "on\n" + " " * 55 + "Mon")
    assert runtime.parse("omniswitch", command, output) == runtime.parse(
        "omniswitch", command, _capture(command)
    )


def test_ethernet_status(runtime: Muninn) -> None:
    """Keep a delimited reason separate and omit absent advertised modes."""
    command = "show interfaces ethernet"
    output = _capture(command).replace('up, ""', 'idle, "New, reason",')
    output = output.replace("1  [ 1000-F 100-F 100-H 10-F 10-H ]", "0")
    entry = runtime.parse("omniswitch", command, output)["interfaces"]["1/1"]
    assert entry["operational_status"] == "idle"
    assert entry["port_down_violation_reason"] == "New, reason"
    assert entry["autonegotiation"] == 0
    assert "autonegotiation_modes" not in entry
    with pytest.raises(ParseError, match="New, reason"):
        runtime.parse("omniswitch", command, output.replace('reason"', "reason"))


def test_repeated_counter_section(runtime: Muninn) -> None:
    """Even placeholder counters cannot repeat a section for the same port."""
    command = "show interfaces ethernet"
    output = _capture(command) + "\n  Rx              :\n  Bytes Received  : -,\n"
    with pytest.raises(ParseError, match="Duplicate.*Rx"):
        runtime.parse("omniswitch", command, output)


def test_lldp_placeholders(runtime: Muninn) -> None:
    """Omit missing quantities while keeping other values on the same line."""
    command = "show lldp remote-system"
    output = (
        _capture(command)
        .replace("25.4 W", "- W")
        .replace("0 (Flags = 0)", "- (Flags = 1)")
    )
    neighbors = runtime.parse("omniswitch", command, output)["neighbors"]
    assert "med_power_value_watts" not in neighbors["1/1"][_MAC]["bb:bb:bb:bb:bb:bb"]
    remote = neighbors["1/24"][_MAC]["GigabitEthernet0/0/47"]
    assert "protocol_vlan_id" not in remote
    assert remote["protocol_vlan_flags"] == 1


def test_extended_id_and_missing_total(runtime: Muninn) -> None:
    """Keep the ID suffix printed under Vlan/SrvcId[:ID]."""
    command = "show mac-address-table"
    output = (
        _capture(command, "003")
        .replace("1   aa:", "1:12345   aa:")
        .replace("above = 4", "above = N/A")
    )
    result = runtime.parse("omniswitch", command, output)
    assert "1/1/1" in result["entries"]["1:12345"][_MAC]
    assert "total_valid_mac_addresses" not in result
