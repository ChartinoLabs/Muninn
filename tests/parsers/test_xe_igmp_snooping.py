"""Exercise variations of the IOS-XE snooping and MAC address-table captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, os: str = "iosxe") -> str:
    directory = Path(__file__).parent / os / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


_COMMANDS = [
    "show ip igmp snooping detail",
    "show ip igmp snooping vlan 666",
    "show ip igmp snooping mrouter",
    "show ip igmp snooping querier",
    "show ip igmp snooping querier vlan 10 detail",
    "show mac address-table aging-time",
    "show mac address-table learning",
    "show mac address-table notification change",
    "show mac address-table count summary",
    "show mac address-table count vlan 100",
]


@pytest.mark.parametrize("command", _COMMANDS)
def test_terminal_output(runtime: Muninn, command: str) -> None:
    """Only strip matching echoes and prompts at the edges."""
    text = _capture(command)
    body = text.split("\n", 1)[1] if command in text.splitlines()[0] else text
    session = f"Edge-1# {command}\n{body}\nEdge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == runtime.parse(
        "iosxe", command, text
    )


@pytest.mark.parametrize("command", _COMMANDS)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Include the unrecognized row in the error, even after valid data."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbad row")


@pytest.mark.parametrize(
    ("command", "index"),
    [
        ("show ip igmp snooping mrouter", 3),
        ("show ip igmp snooping querier", 2),
        ("show mac address-table aging-time", 3),
        ("show mac address-table count summary", 1),
        ("show mac address-table count vlan 100", 1),
    ],
)
def test_duplicate_entries(runtime: Muninn, command: str, index: int) -> None:
    """A repeated key must never overwrite another entry."""
    text = _capture(command)
    with pytest.raises(ParseError, match="[Dd]uplicate"):
        runtime.parse("iosxe", command, text + "\n" + text.splitlines()[index])


def test_multiple_queriers(runtime: Muninn) -> None:
    """Retain both addresses on a repeated VLAN and omit an unset port."""
    command = "show ip igmp snooping querier"
    text = _capture(command).replace("10        ", "1         ").replace("Switch", "--")
    entries = runtime.parse("iosxe", command, text)["vlans"]["1"]
    assert entries["193.1.1.1"] == {"igmp_version": "v2"}
    assert entries["192.1.1.1"]["port"] == "FourHundredGigabitEthernet1/0/31"


def test_down_querier(runtime: Muninn) -> None:
    """Keep a new operational state without inventing a version."""
    command = "show ip igmp snooping querier vlan 10 detail"
    text = _capture(command).replace("Non-Querier", "Down")
    text = text.replace(
        "operational version            : 2", "operational version : N/A"
    )
    status = runtime.parse("iosxe", command, text)["vlans"]["10"]
    assert status["operational_state"] == "Down"
    assert "operational_version" not in status
    assert status["tcn_query_pending_count"] == 0


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("iosxe", "show ip igmp snooping"),
        ("iosxe", "show mac address-table count"),
        ("ios", "show mac address-table count"),
    ],
)
def test_released_forms(runtime: Muninn, os: str, command: str) -> None:
    """Existing forms still tolerate unrelated lines."""
    text = _capture(command, os)
    edited = text.replace("\n", "\nExtra field: future\n", 1)
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_blank_querier_columns(runtime: Muninn) -> None:
    """Use column alignment to distinguish missing versions and ports."""
    command = "show ip igmp snooping querier"
    text = _capture(command).replace("Switch", "").replace("v2", "  ", 1)
    text = text.replace("Fou1/0/31", "")
    entries = runtime.parse("iosxe", command, text)["vlans"]
    assert entries["1"]["193.1.1.1"] == {}
    assert entries["10"]["192.1.1.1"] == {"igmp_version": "v2"}
    text = _capture(command).replace("v2", "  ", 1)
    assert runtime.parse("iosxe", command, text)["vlans"]["1"]["193.1.1.1"] == {
        "port": "Switch"
    }


def test_querier_placeholders(runtime: Muninn) -> None:
    """Keep printed qualifiers independently of missing values."""
    command = "show ip igmp snooping querier vlan 100 detail"
    text = _capture(command).replace("10s", "--s").replace("1.1.1.1", "N/A")
    result = runtime.parse("iosxe", command, text.replace("Enabled", "--"))
    assert "max_response_time_seconds" not in result["querier"]
    status = result["vlans"]["100"]
    assert "admin_state" not in status and status["state_inherited"]
    assert "elected_querier" not in status and status["elected_querier_local"]


def test_router_ports(runtime: Muninn) -> None:
    """Read wrapped port lists and omit placeholder learning types."""
    command = "show ip igmp snooping mrouter"
    text = _capture(command).replace("327    Router", "327    ")
    text = text.replace("Po47(dynamic), Router", "Po47(not set),\n        Router")
    vlans = runtime.parse("iosxe", command, text)["vlans"]
    assert vlans["327"] == {}
    assert vlans["637"] == {"Port-channel47": {}, "Router": {}}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, text + "\n327    --")


def test_blank_aging_time(runtime: Muninn) -> None:
    """Keep a VLAN when its aging time is blank."""
    command = "show mac address-table aging-time"
    text = _capture(command).replace("10      10", "10      ")
    assert runtime.parse("iosxe", command, text)["vlans"] == {"10": {}}


def test_learning_list(runtime: Muninn) -> None:
    """Validate VLAN ranges across line breaks and absent lists."""
    command = "show mac address-table learning"
    text = _capture(command)
    wrapped = text.replace(",105", ",\n                            105")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, text
    )
    assert "vlans" not in runtime.parse(
        "iosxe", command, text.replace("10,101-103,105", "N/A")
    )
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, text.replace("105", "10"))


@pytest.mark.parametrize("suffix", ["summary", "vlan 100"])
def test_missing_count(runtime: Muninn, suffix: str) -> None:
    """Preserve the other counts when one is unavailable."""
    command = f"show mac address-table count {suffix}"
    text = _capture(command).replace(
        "Static  Address Count  : 0", "Static Address Count : --"
    )
    result = runtime.parse("iosxe", command, text)
    if suffix == "summary":
        assert "total_static_address_count" not in result
        assert result["total_dynamic_address_count"] == 15
    else:
        assert result["vlans"]["100"] == {
            "dynamic_address_count": 0,
            "total_mac_addresses": 0,
        }


def test_mid_table_echo(runtime: Muninn) -> None:
    """A command inside the history table is an unreadable row."""
    command = "show mac address-table notification change"
    with pytest.raises(ParseError, match="history row"):
        runtime.parse("iosxe", command, _capture(command) + "\n" + command)
