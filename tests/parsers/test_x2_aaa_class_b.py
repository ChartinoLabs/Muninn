"""Exercise IOS-XE LDAP, Auto Smartports, and template report boundaries."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_LDAP = "show ldap server Test-LDAP statistics"
_PHONE = "show macro auto device phone"
_GROUP = "show macro auto address-group test_add"
_TEMPLATES = "show auto configuration template builtin"


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show macro auto device",
        _PHONE,
        _GROUP,
        _TEMPLATES,
        f"{_TEMPLATES} IP_PHONE_INTERFACE_TEMPLATE",
    ],
)
def test_cli_prompts(runtime: Muninn, command: str) -> None:
    """Ignore the initial command echo and final prompt on a terminal capture."""
    output = _capture(command)
    framed = f"Switch-1# {command}\n{output}\nSwitch-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, output
    )


@pytest.mark.parametrize(
    ("command", "original", "damaged"),
    [
        (_LDAP, "ResultEntry:0", "ResultEntry:bad"),
        (_PHONE, "VOICE_VLAN=2", "broken"),
        (_PHONE, "VOICE_VLAN=2", "ACCESS_VLAN=2"),
        (_GROUP, "1111.2222.3333", "invalid-mac"),
        (_TEMPLATES, "switchport block unicast", "bad row"),
        (_TEMPLATES, "DMP_INTERFACE_TEMPLATE", "IP_CAMERA_INTERFACE_TEMPLATE"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, original: str, damaged: str) -> None:
    """Include malformed data and duplicate keys in the error."""
    output = _capture(command).replace(original, damaged, 1)
    with pytest.raises(ParseError, match=damaged):
        runtime.parse("iosxe", command, output)


def test_ldap_partial_statistics(runtime: Muninn) -> None:
    """Keep nonzero counters and omit missing values without a command echo."""
    output = _capture(_LDAP).split("\n", 1)[1]
    output = output.replace("Sent:0, Received:0", "Sent:12, Received:N/A")
    output = output.replace("Total bind      [Request:0, Response:0]\n", "")
    output = output.replace("Success:0, Failures:0", "Success:3, Failures:1")
    result = runtime.parse("iosxe", _LDAP, output)
    assert result["total_messages"] == {"sent": 12}
    assert "total_bind" not in result
    assert result["bind"] == {"success": 3, "failures": 1}


def test_ldap_counter_spacing(runtime: Muninn) -> None:
    """Keep padded counts beside a blank counter."""
    output = _capture(_LDAP).replace("Sent:0, Received:0", "Sent: 12 , Received:")
    output = output.replace("[0]", "[ 4 ]").replace("Timeouts:0", "Timeouts: 5 ")
    result = runtime.parse("iosxe", _LDAP, output)
    assert result["total_messages"] == {"sent": 12}
    assert result["missing_attrs_in_entry"] == 4
    assert result["connection"]["timeouts"] == 5


def test_empty_macro_values(runtime: Muninn) -> None:
    """Blank settings and individual placeholders leave other parameters intact."""
    output = _capture(_PHONE).replace(
        "Current Macro:CISCO_PHONE_AUTO_SMARTPORT", "Current Macro:"
    )
    output = output.replace("ACCESS_VLAN VOICE_VLAN", "ACCESS_VLAN not set")
    output = output.replace(
        "Current Parameters:ACCESS_VLAN=1", "Current Parameters:ACCESS_VLAN="
    )
    phone = runtime.parse("iosxe", _PHONE, output)["devices"]["phone"]
    assert "current_macro" not in phone
    assert phone["configurable_parameters"] == ["ACCESS_VLAN"]
    assert phone["current_parameters"] == {"VOICE_VLAN": "2"}


def test_macro_parameters(runtime: Muninn) -> None:
    """Keep defaults independent of omitted current settings."""
    output = _capture(_PHONE).replace(
        "Current Macro:CISCO_PHONE_AUTO_SMARTPORT", "Current Macro:--"
    )
    output = output.replace(
        "Current Parameters:ACCESS_VLAN=1", "Current Parameters:ACCESS_VLAN=not set"
    )
    phone = runtime.parse("iosxe", _PHONE, output)["devices"]["phone"]
    assert "current_macro" not in phone
    assert phone["default_parameters"]["ACCESS_VLAN"] == "1"
    assert phone["current_parameters"] == {"VOICE_VLAN": "2"}


def test_unset_macro_settings(runtime: Muninn) -> None:
    """A reported name survives when all the printed settings are unset."""
    name, default, *_ = _capture(_PHONE).splitlines()
    output = name + "\n" + default.replace("CISCO_PHONE_AUTO_SMARTPORT", "--")
    assert runtime.parse("iosxe", _PHONE, output)["devices"] == {"phone": {}}


def test_group_members(runtime: Muninn) -> None:
    """Collect distinct members and reject a repeated group and MAC pair."""
    output = _capture(_GROUP)
    row = output.splitlines()[-1]
    extra = row.replace("1111.2222.3333", "0011.2233.4455")
    result = runtime.parse("iosxe", _GROUP, f"{output}\n{extra}")
    assert result["address_groups"]["test_add"]["mac_addresses"] == [
        "1111.2222.3333",
        "0011.2233.4455",
    ]
    with pytest.raises(ParseError, match="Duplicate MAC"):
        runtime.parse("iosxe", _GROUP, f"{output}\n{row}")


def test_group_columns(runtime: Muninn) -> None:
    """An empty OUI must not move an address between columns."""
    output = _capture(_GROUP)
    header, _, row = output.splitlines()[-3:]
    oui, mac = header.index("OUI"), header.index("MAC ADDRESS")
    misplaced = row[:oui] + row[mac:]
    with pytest.raises(ParseError, match="1111.2222.3333"):
        runtime.parse("iosxe", _GROUP, output.replace(row, misplaced))
    marked = row[:oui] + "--" + row[oui + 2 :]
    assert runtime.parse("iosxe", _GROUP, output.replace(row, marked)) == runtime.parse(
        "iosxe", _GROUP, output
    )


def test_wrapped_group_name(runtime: Muninn) -> None:
    """Keep the group name when its MAC column wraps onto another line."""
    name = "access_points_" * 3
    output = _capture(_GROUP).replace("test_add", name + "\n" + " " * 8)
    groups = runtime.parse("iosxe", _GROUP, output)["address_groups"]
    assert groups == {name: {"mac_addresses": ["1111.2222.3333"]}}
    with pytest.raises(ParseError, match=name):
        runtime.parse("iosxe", _GROUP, output.replace(" " * 44, " " * 32))


def test_template_operands(runtime: Muninn) -> None:
    """Preserve the complete configuration text with unavailable operands."""
    output = _capture(_TEMPLATES).replace("maximum 3", "maximum --")
    output = output.replace("interval 30", "interval N/A").replace("rate 15", "rate -")
    templates = runtime.parse("iosxe", _TEMPLATES, output)["templates"]
    commands = templates["TP_INTERFACE_TEMPLATE"]["definition"]
    assert commands[0] == "switchport port-security maximum --"
    assert "load-interval N/A" in commands
    assert "ip dhcp snooping limit rate -" in commands
