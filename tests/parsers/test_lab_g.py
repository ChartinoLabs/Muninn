"""NX-OS process, version, and HSRP cases beyond the captured replies."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_NXOS = Path(__file__).parent / "nxos"


def _capture(command: str, case: str = "001") -> str:
    folder = _NXOS / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


def test_process_rows(runtime: Muninn) -> None:
    """Even repeated stopped processes without PIDs count as separate rows."""
    text = _capture("show processes", "003")
    rows = text.partition("\n\nState:")[0].splitlines()[2:]
    processes = runtime.parse("nxos", "show processes", text)["processes"]
    assert sum(map(len, processes.values())) == len(rows)
    for name in ("nginx", "ospf", "eigrp"):
        pids = [row.split()[0] for row in rows if row.split()[-1] == name]
        assert [str(entry.get("pid", "-")) for entry in processes[name]] == pids


def test_process_placeholders_and_name(runtime: Muninn) -> None:
    """Retain the row when a column has no value and the name contains spaces."""
    text = _capture("show processes").replace(
        "b8dffed3            1     -     O  init", "-   --   N/A   O  worker/0 task"
    )
    processes = runtime.parse("nxos", "show processes", text)["processes"]
    assert processes["worker/0 task"] == [{"pid": 1, "state": "S", "type": "O"}]


def test_process_notice(runtime: Muninn) -> None:
    """A numeric progress message is not a process row."""
    text = _capture("show processes")
    edited = text.replace("init\n", "init\n5 of 6 workers ready to start\n")
    assert runtime.parse("nxos", "show processes", edited) == runtime.parse(
        "nxos", "show processes", text
    )


def test_version_needs_software(runtime: Muninn) -> None:
    """Hardware details alone cannot identify a version reply."""
    text = _capture("show version", "010")
    with pytest.raises(ParseError):
        runtime.parse("nxos", "show version", text[text.index("Hardware") :])
    with pytest.raises(ParseError):
        runtime.parse(
            "nxos", "show version", text.replace("10.5(6) [Maintenance Release]", "--")
        )


@pytest.mark.parametrize("command", ["show hsrp", "show hsrp all", "show hsrp brief"])
def test_same_group_number(runtime: Muninn, command: str) -> None:
    """Group numbers may repeat across address families."""
    source = command.removesuffix(" all")
    text = _capture(source).replace(" 20 ", " 10 ").replace("Vlan10", "Vl10")
    interface = runtime.parse("nxos", command, text)["interfaces"]["Vlan10"]
    families = interface["address_families"]
    assert families["IPv4"]["groups"]["10"]["virtual_ip"] == "10.10.10.1"
    assert families["IPv6"]["groups"]["10"]["virtual_ip"] == "fe80::5:73ff:fea0:14"


@pytest.mark.parametrize("command", ["show hsrp", "show hsrp brief"])
def test_duplicate_group(runtime: Muninn, command: str) -> None:
    """Repeating a group within one address family is ambiguous."""
    text = _capture(command)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", command, text + "\n" + text)


def test_secondary_list_with_notice(runtime: Muninn) -> None:
    """An unrelated line cannot hide the following secondary VIP."""
    text = _capture("show hsrp")
    edited = text.replace(
        "Secondary VIP(s):",
        "Secondary VIP(s):\n\n    Vlan10 - Group count: 5\n12:34:56",
    )
    assert runtime.parse("nxos", "show hsrp", edited) == runtime.parse(
        "nxos", "show hsrp", text
    )


def test_partial_router_values(runtime: Muninn) -> None:
    """The remote address, priority, and expiry can be read independently."""
    text = _capture("show hsrp").replace("priority 90 expires", "priority -- expires")
    text = text.replace(" expires in 8.709000 sec(s)", "")
    result = runtime.parse("nxos", "show hsrp all", text)
    families = result["interfaces"]["Vlan10"]["address_families"]
    assert families["IPv4"]["groups"]["10"]["standby_router"] == {
        "address": "10.10.10.3",
        "expires_in_seconds": 8.137,
    }
    assert families["IPv6"]["groups"]["20"]["active_router"] == {
        "address": "fe80::500b:a7ff:fe10:1b08",
        "priority": 110,
    }


def test_brief_blank_addresses(runtime: Muninn) -> None:
    """A blank standby column or trailing VIP must not shift another address."""
    text = _capture("show hsrp brief").replace("10.10.10.3", " " * 10)
    text = text.replace("fe80::5:73ff:fea0:14 (impl auto EUI64)", "")
    result = runtime.parse("nxos", "show hsrp brief", text)
    families = result["interfaces"]["Vlan10"]["address_families"]
    v4 = families["IPv4"]["groups"]["10"]
    v6 = families["IPv6"]["groups"]["20"]
    assert "standby_router" not in v4 and v4["virtual_ip"] == "10.10.10.1"
    assert v6["standby_router"] == "local" and "virtual_ip" not in v6


@pytest.mark.parametrize("prompt", ["nx#", "nx>"])
def test_brief_wrapped_interface(runtime: Muninn, prompt: str) -> None:
    """A wrapped interface still owns its following group."""
    text = _capture("show hsrp brief").replace("Vlan10", "Ethernet1/14.110\n      ", 1)
    result = runtime.parse(
        "nxos", "show hsrp brief", f"{prompt} show hsrp brief\n{text}\n{prompt}"
    )
    families = result["interfaces"]["Ethernet1/14.110"]["address_families"]
    assert families["IPv4"]["groups"]["10"]["priority"] == 110


def test_brief_without_preempt(runtime: Muninn) -> None:
    """A blank flag and missing peer leave the remaining columns intact."""
    text = _capture("show hsrp brief").replace("P Active", "  Listen")
    text = text.replace("10.10.10.3", "unknown")
    result = runtime.parse("nxos", "show hsrp brief", text)
    family = result["interfaces"]["Vlan10"]["address_families"]["IPv4"]
    entry = family["groups"]["10"]
    assert entry["state"] == "Listen"
    assert "preempt" not in entry and "standby_router" not in entry
    assert entry["virtual_ip"] == "10.10.10.1"


@pytest.mark.parametrize(
    ("command", "old", "new"),
    [
        ("show processes", "26687", "broken"),
        ("show processes", "0     O  agetty", "broken     O  agetty"),
        ("show hsrp", "Group 20", "Group broken"),
        ("show hsrp", "priority 90 expires", "priority broken expires"),
        ("show hsrp brief", "Group addr", "Group addr\nbroken row"),
        ("show hsrp brief", "10.10.10.3", "broken"),
        ("show hsrp brief", "20 * 90", "20 * broken"),
        ("show hsrp brief", "10.10.10.1      (conf)", "(broken)"),
    ],
)
def test_invalid_row(runtime: Muninn, command: str, old: str, new: str) -> None:
    """A later malformed row must not silently discard or misattribute data."""
    text = _capture(command).replace(old, new)
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("nxos", command, text)
