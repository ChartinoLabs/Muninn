"""Check IOS-XE FED multicast command selection and incomplete entries."""

import re
from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_PREFIX = "show platform software fed "


def _capture(suffix: str) -> str:
    directory = Path(__file__).parent / "iosxe" / (_PREFIX + suffix).replace(" ", "_")
    return next(directory.glob("*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "ip mfib count",
        "ipv6 mfib summary",
        "ip mfib vrf blue count",
        "ip mfib vrf blue 239.0.0.1 detail",
        "ipv6 mfib ff02::1",
        "ip mfib 239.0.0.1 * detail",
        "ipv6 mfib vrf blue ff35::1 2001:db8::1",
        "ipv6 multicast interface 0x123",
        "oifset config",
        "ip igmp snooping groups count",
        "ipv6 mld snooping groups vlan 123",
    ],
)
def test_unique_lookup(runtime: Muninn, suffix: str) -> None:
    """Handle switch numbers and both roles without overlapping routes."""
    parsers = set()
    for target in ("active", "standby", "switch 2", "switch active", "switch standby"):
        command = f"{_PREFIX}{target} {suffix}"
        (candidate,) = runtime.registry.get_parser_candidates("iosxe", command)
        parsers.add(candidate.parser_cls)
    assert len(parsers) == 1


@pytest.mark.parametrize(
    "suffix", ["2 ip mfib count", "active ip mfib 225.0.0.1 | count"]
)
def test_invalid_forms(runtime: Muninn, suffix: str) -> None:
    """Exclude pipes and unqualified switch numbers."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe", _PREFIX + suffix, _capture("switch active ipv6 mfib count")
        )


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("active ip mfib vrf red 225.1.1.1 55.55.55.2", "0xf8004401"),
        ("switch active oifset l2m", "Po103_V103"),
        ("active ipv6 mld snooping vlan 13", "(hw_flag:1)"),
        ("switch active ip igmp snooping group", "HundredGigE2/0/1"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, value: str) -> None:
    """Report a damaged table row even when other rows parsed successfully."""
    text = _capture(command)
    row = next(row for row in text.splitlines() if value in row)
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse(
            "iosxe", _PREFIX + command, text.replace(row, "unreadable row", 1)
        )


def test_duplicate_group(runtime: Muninn) -> None:
    """Reject a repeated VLAN and group pair."""
    command = "switch active ip igmp snooping groups vlan 13"
    text = _capture(command)
    with pytest.raises(ParseError, match="225.0.0.1"):
        runtime.parse("iosxe", _PREFIX + command, text + "\n" + text)


def test_partial_vlan(runtime: Muninn) -> None:
    """Keep a new operational state and omit an unreported handle."""
    command = "active ip igmp snooping vlan 20"
    text = _capture(command).replace("Up", "Down").replace("0x7fe778ecc768", "N/A")
    vlan = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["20"]
    assert vlan["oper_state"] == "Down"
    assert "rep_ri_handle" not in vlan


def test_counter_placeholder(runtime: Muninn) -> None:
    """A missing maximum leaves the current count intact."""
    command = "active ip igmp snooping summary"
    text = _capture(command).replace("2001/2057", "2001/N/A")
    result = runtime.parse("iosxe", _PREFIX + command, text)
    assert result["port"] == {"current_count": 2001}


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("active ip igmp snooping vlan 20", "No"),
        ("switch active ip igmp snooping vlan 3000", "NO"),
        ("switch active ip igmp snooping groups vlan 13", "No"),
    ],
)
def test_invalid_flag(runtime: Muninn, command: str, value: str) -> None:
    """Distinguish the yes/no flags from open-ended state fields."""
    text = _capture(command).replace(value, "unexpected", 1)
    with pytest.raises(ParseError, match="unexpected"):
        runtime.parse("iosxe", _PREFIX + command, text)


def test_missing_forwarding_count(runtime: Muninn) -> None:
    """The slash within N/A does not delimit the forwarding counts."""
    command = "switch active ip mfib 232.1.1.1 119.1.1.2 detail"
    text = _capture(command).replace("1/1", "1/N/A")
    route = runtime.parse("iosxe", _PREFIX + command, text)["mvrfs"]["0"]["232.1.1.1"][
        "119.1.1.2"
    ]
    assert route["ios_f_ifs"] == 1
    assert "mlist_f_ifs" not in route


@pytest.mark.parametrize("missing", ["N/A", "   "])
def test_missing_port_oid(runtime: Muninn, missing: str) -> None:
    """Keep hardware object IDs aligned around an absent middle value."""
    command = "switch active oifset l3m hash 9a7bd17c detail"
    text = _capture(command).replace("649 / 636 / 0", f"649 / {missing} / 0")
    sets = runtime.parse("iosxe", _PREFIX + command, text)["fsets"]
    item = sets["0x300000000002f4fc"]["mioitems"]["0xffffffff"]
    assert item["asics"]["0"] == {"l3_port_oid": "649", "nh_oid": "0"}


def test_duplicate_placeholder(runtime: Muninn) -> None:
    """An omitted value still counts as a field occurrence."""
    command = "active ip mfib vrf red 225.1.1.1 55.55.55.2"
    text = _capture(command)
    row = next(line for line in text.splitlines() if "Mlist Flags" in line)
    with pytest.raises(ParseError, match="Mlist Flags"):
        runtime.parse("iosxe", _PREFIX + command, text.replace(row, row + "\n" + row))


def test_broken_route_header(runtime: Muninn) -> None:
    """Identify a damaged heading before reporting any subsequent duplicates."""
    command = "active ip mfib vrf red 227.0.0.1 detail"
    text = _capture(command).replace("11.11.11.2,", "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", _PREFIX + command, text)


@pytest.mark.parametrize("suffix", ["ip mfib count", "ip mfib vrf count"])
def test_released_count_with_extra_lines(runtime: Muninn, suffix: str) -> None:
    """Preserve the first matching count in a longer transcript."""
    text = _capture(suffix)
    command = _PREFIX + suffix
    assert runtime.parse("iosxe", command, f"Banner\n{text}\nFooter") == runtime.parse(
        "iosxe", command, text
    )


def test_multiple_pim_vrfs(runtime: Muninn) -> None:
    """The software state precedes the VRF it describes."""
    command = "active ip multicast interface 0x55"
    text = _capture(command)
    idle = text.replace(":0", ":1").replace("Enabled", "Idle")
    vrfs = runtime.parse("iosxe", _PREFIX + command, text + "\n" + idle)["vrfs"]
    assert vrfs["0"]["hw_pim_state"] == {"0": "Enabled"}
    assert vrfs["1"] == {"pim_state": "Idle", "hw_pim_state": {"0": "Idle"}}


@pytest.mark.parametrize("missing", ["--------", "---", "F NS", "SVI_IF", "NORMAL"])
def test_sparse_mfib_oif(runtime: Muninn, missing: str) -> None:
    """Blank columns must not consume an adjacent flag or message type."""
    command = "switch active ip mfib 232.1.1.1 119.1.1.2 detail"
    text = re.sub(
        rf"(?<!\S){missing}(?!\S)", " " * len(missing), _capture(command), count=1
    )
    route = runtime.parse("iosxe", _PREFIX + command, text)["mvrfs"]["0"]["232.1.1.1"]
    item = route["119.1.1.2"]["oif_details"]["0xf8005441"]
    expected = {
        "interface": "Vlan109",
        "flags": ["F", "NS"],
        "intf_type": "SVI_IF",
        "msg_type": "NORMAL",
    }
    if missing == "F NS":
        del expected["flags"]
    assert item == {k: v for k, v in expected.items() if v != missing}


@pytest.mark.parametrize("separator", ["", "\n    "])
def test_full_interface_column(runtime: Muninn, separator: str) -> None:
    """The next column can touch a long name or continue below it."""
    command = "active ip mfib vrf red 225.1.1.1 55.55.55.2"
    name = "HundredGigabitEthernet1/0/48"
    text = _capture(command).replace("Po20               ", name + separator)
    route = runtime.parse("iosxe", _PREFIX + command, text)["mvrfs"]["2"]["225.1.1.1"]
    item = route["55.55.55.2"]["oif_details"]["0xf8004401"]
    assert item == {
        "interface": name,
        "parent_if": "FiftyGigabitEthernet1/0/41",
        "flags": ["F", "NS"],
    }


def test_sparse_oifset(runtime: Muninn) -> None:
    """Keep the interface type aligned with blank physical and flags cells."""
    command = "switch active oifset l3m hash 35ddf2ee detail"
    text = (
        _capture(command)
        .replace("Gi1/0/26          phy_if", " " * 18 + "phy_if")
        .replace("InHw", "")
    )
    sets = runtime.parse("iosxe", _PREFIX + command, text)["fsets"]
    item = sets["0x3000000000000007"]["mioitems"]["0xf8004e31"]
    assert item["if_type"] == "phy_if"
    assert "physical_if" not in item and "flags" not in item


def test_virtual_port_without_physical_interface(runtime: Muninn) -> None:
    """A blank last cell leaves the VP and its flags intact."""
    command = "switch active oifset l2m"
    text = _capture(command).replace("-------------", "")
    sets = runtime.parse("iosxe", _PREFIX + command, text)["fsets"]
    item = sets["0x2000000000000003"]["vp_interfaces"]["Port-channel103_V103"]
    assert item["interface"] == "Port-channel103"
    assert "physical_interface" not in item


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("switch active ip igmp snooping groups vlan 13", "1787"),
        (
            "switch active ip igmp snooping group vlan 10 225.0.0.1 detail",
            "Hw Mcid Oid[0]",
        ),
        ("switch active ipv6 mld snooping vlan 13 detail", "Multicast state"),
        ("switch active oifset l2m hash 99661bff detail", "l2_ac_oid"),
        ("switch active oifset l3m hash 9a7bd17c detail", "mcid_oid"),
        ("switch active oifset", "L2M Fset Last Used Urid"),
    ],
)
def test_duplicate_hardware_value(runtime: Muninn, command: str, value: str) -> None:
    """A second occurrence cannot hide behind a placeholder."""
    text = _capture(command)
    row = next(line for line in text.splitlines() if value in line)
    blank = row.replace("0x200000000000bb71", "-").replace("0 approx.", "- approx.")
    if blank == row:
        blank = row.rsplit(":", 1)[0] + ": N/A" + (")" if row.endswith(")") else "")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", _PREFIX + command, text.replace(row, row + "\n" + blank))


def test_snooping_port_placeholders(runtime: Muninn) -> None:
    """A wrapped member placeholder leaves the logical channel present."""
    command = "switch active ip igmp snooping group vlan 10 225.0.0.1"
    text = _capture(command).replace(" (Port:HundredGigE1/1/0/21)", "\n (Port:N/A)")
    group = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["10"]["225.0.0.1"]
    assert group["member_ports"] == ["Port-channel2"]
    assert "member_ports_details" not in group


def test_missing_nve_handle(runtime: Muninn) -> None:
    """Keep the VNI when its handle is unreported."""
    command = "active ipv6 mld snooping groups vlan 20"
    text = _capture(command).replace("0x200000063", "N/A")
    group = runtime.parse("iosxe", _PREFIX + command, text)["vlans"]["20"]["ff1e::50"]
    assert "nve1.VNI60020" in group["member_ports"]
    assert "member_ports_details" not in group


def test_missing_hardware_field(runtime: Muninn) -> None:
    """Preserve adjacent identifiers around a two-word placeholder."""
    command = "switch active ip mfib 232.1.1.1 119.1.1.2 detail"
    text = _capture(command).replace("7744", "not set")
    route = runtime.parse("iosxe", _PREFIX + command, text)["mvrfs"]["0"]["232.1.1.1"]
    hardware = route["119.1.1.2"]["hardware_info"]["0"]
    assert "rpf_port_oid" not in hardware and hardware["ip_mcid_oid"] == "7771"


def test_missing_member_key(runtime: Muninn) -> None:
    """A missing hardware object ID cannot identify a member."""
    command = "switch active oifset l3m hash 9a7bd17c detail"
    text = _capture(command).replace("stackport: 649", "stackport: -")
    with pytest.raises(ParseError, match="stackport"):
        runtime.parse("iosxe", _PREFIX + command, text)
