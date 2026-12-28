"""Check variations of the IOS-XE IPv6 multicast captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "iosxe"


def _capture(command: str, case: str = "001_*") -> str:
    folder = _FIXTURES / command.replace(" ", "_")
    return next(folder.glob(f"{case}/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show ipv6 mld groups",
        "show ipv6 mld groups detail",
        "show ipv6 mld interface",
        "show ipv6 mld snooping",
        "show ipv6 mld snooping address vlan 100",
        "show ipv6 mld snooping mrouter",
        "show ipv6 mld snooping querier",
        "show ipv6 mroute",
        "show ipv6 pim interface",
        "show ipv6 pim bsr election",
        "show ipv6 pim bsr candidate-rp",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Every table rejects damaged rows even after valid data."""
    raw = _capture(command).rstrip() + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, raw)


def test_mld_membership_identity(runtime: Muninn) -> None:
    """One group can have multiple interfaces, each with its own timers."""
    command = "show ipv6 mld groups"
    raw = _capture(command)
    row = raw.splitlines()[-1]
    with pytest.raises(ParseError, match="FF1E::3"):
        runtime.parse("iosxe", command, raw + row)
    second = row.replace("Te1/0/3", "Gi1/0/4").replace("00:02:53", "--")
    members = runtime.parse("iosxe", command, raw + second)["groups"]["FF1E::3"]
    assert members["GigabitEthernet1/0/4"] == {"uptime": "00:01:49"}
    assert members["TenGigabitEthernet1/0/3"]["expires"] == "00:02:53"


def test_partial_pim_interface(runtime: Muninn) -> None:
    """A down interface can lack address, DR, and priority information."""
    raw = _capture("show ipv6 pim interface").split("Address:", 1)[0]
    raw = raw.rstrip().removesuffix("1").replace("on ", "down ") + "N/A"
    result = runtime.parse("iosxe", "show ipv6 pim interface", raw)
    assert result["interfaces"]["GigabitEthernet1"] == {
        "pim": "down",
        "neighbor_count": 1,
        "hello_interval": 30,
    }


def test_duplicate_next_hop(runtime: Muninn) -> None:
    """A repeated next hop cannot overwrite a previous timer."""
    raw = _capture("show ipv6 mroute", "002_next_hops")
    with pytest.raises(ParseError, match="100:44:44::44"):
        runtime.parse(
            "iosxe",
            "show ipv6 mroute vrf red 192:168:3::1 ff45::1",
            raw.replace("100:55:55::55", "100:44:44::44"),
        )


@pytest.mark.parametrize(
    ("command", "unsupported"),
    [
        ("mld interface", "mld vrf red interface summary"),
        ("mld groups detail", "mld vrf red groups detail summary"),
        ("mld groups detail", "mld groups FF05::101 Gi1 detail"),
        ("pim interface", "pim vrf red interface summary"),
        ("mroute", "mroute verbose"),
        ("mroute", "mroute ff45::1"),
        ("mroute", "mroute vrf red ff45::1"),
        ("mroute", "mroute vrf red|include"),
    ],
)
def test_uncaptured_filters(runtime: Muninn, command: str, unsupported: str) -> None:
    """Only register filters demonstrated in the captures."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe", "show ipv6 " + unsupported, _capture("show ipv6 " + command)
        )


def test_prompt_boundaries(runtime: Muninn) -> None:
    """Strip prompts only at the start and end of a session."""
    command = "show ipv6 mld groups"
    raw = _capture(command)
    session = ("R1# " + raw + "R1#\n").replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, session) == runtime.parse(
        "iosxe", command, raw
    )
    with pytest.raises(ParseError, match="R1#"):
        runtime.parse("iosxe", command, session + raw)


def test_single_membership_timer(runtime: Muninn) -> None:
    """The timer belongs to the column it occupies."""
    command = "show ipv6 mld groups"
    raw = (
        _capture(command)
        .replace("00:01:49", " " * 8, 1)
        .replace("00:01:49  00:02:53", "00:01:49", 1)
    )
    groups = runtime.parse("iosxe", command, raw)["groups"]
    assert groups["FF1E::1"]["TenGigabitEthernet1/0/3"] == {"expires": "00:02:53"}
    assert groups["FF1E::2"]["TenGigabitEthernet1/0/3"] == {"uptime": "00:01:49"}


def test_source_columns(runtime: Muninn) -> None:
    """A blank forwarding state leaves all flags intact."""
    command = "show ipv6 mld groups detail"
    raw = _capture(command).replace("Yes", "   ", 1)
    entry = runtime.parse("iosxe", command, raw)["groups"]["FF15:1::1"][
        "GigabitEthernet1"
    ]
    source = entry["sources"]["2001:DB8:2:2::2"]
    assert "forwarding" not in source
    assert source["flags"] == ["Remote", "Local", "2D"]


def test_partial_limits(runtime: Muninn) -> None:
    """Keep reported counts even when the other limit is absent."""
    command = "show ipv6 mld interface"
    raw = _capture(command).replace("64000", "N/A").replace("366", "not set")
    raw = raw.replace("Interface State Limit : 0", "Interface State Limit : --")
    result = runtime.parse("iosxe", command, raw)
    assert result["global_state_limit"] == {"active": 0}
    entry = result["interfaces"]["GigabitEthernet1"]
    assert entry["state_limit"] == {"maximum": 6400}
    assert "query_interval_seconds" not in entry


def test_snooping_columns(runtime: Muninn) -> None:
    """Keep ports aligned across missing versions and wrapped group addresses."""
    command = "show ipv6 mld snooping address vlan 100"
    raw = _capture(command).replace("v1", "  ")
    address = "FF1E:11:12:13:14:15:16:17"
    raw = raw.replace("FF1E:11::5               ", address + "\n" + " " * 35)
    entry = runtime.parse("iosxe", command, raw)["vlans"]["100"][address]
    assert entry == {"type": "mld", "ports": ["TwentyFiveGigE1/0/30"]}
    raw = _capture(command).replace("Twe1/0/30", "")
    assert (
        "ports"
        not in runtime.parse("iosxe", command, raw)["vlans"]["100"]["FF1E:11::5"]
    )


def test_querier_columns(runtime: Muninn) -> None:
    """Inline and wrapped queriers can each have a missing column."""
    command = "show ipv6 mld snooping querier"
    raw = _capture(command).replace("v2", "  ", 1).replace("Et0/0", "")
    vlans = runtime.parse("iosxe", command, raw)["vlans"]
    assert vlans["1"]["FE80:0:9D35:8473:A8BB:CCFF:FE00:400"] == {"port": "Switch"}
    assert vlans["103"]["FE80::A"] == {"mld_version": "v1"}
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", command, raw.replace("Switch", "garbage", 1))


def test_router_port(runtime: Muninn) -> None:
    """Distinguish a blank router port from an invalid port."""
    command = "show ipv6 mld snooping mrouter"
    raw = _capture(command)
    assert (
        runtime.parse("iosxe", command, raw.replace("Router", "", 1))["vlans"]["100"]
        == []
    )
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", command, raw.replace("Router", "garbage", 1))


@pytest.mark.parametrize("gap", ["", "\n" + " " * 19])
def test_long_pim_interface(runtime: Muninn, gap: str) -> None:
    """An interface may fill its column or push the state onto the next line."""
    command = "show ipv6 pim interface"
    raw = _capture(command).replace("GigabitEthernet1   ", "TwentyFiveGigE1/0/1" + gap)
    entry = runtime.parse("iosxe", command, raw)["interfaces"]["TwentyFiveGigE1/0/1"]
    assert entry["pim"] == "on"
    assert entry["neighbor_count"] == 1


def test_sparse_pim_columns(runtime: Muninn) -> None:
    """Keep the hello interval between two empty numeric columns."""
    command = "show ipv6 pim interface"
    raw = _capture(command).replace("on    1     30     1", "idle        never", 1)
    entry = runtime.parse("iosxe", command, raw)["interfaces"]["GigabitEthernet1"]
    assert entry["pim"] == "idle"
    assert entry["hello_interval"] == "never"
    assert "neighbor_count" not in entry and "dr_priority" not in entry


def test_timer_words(runtime: Muninn) -> None:
    """Preserve explicit timer states in numeric timer columns."""
    command = "show ipv6 mld snooping"
    raw = _capture(command).replace("1000", "never")
    settings = runtime.parse("iosxe", command, raw)["global_settings"]
    assert settings["last_listener_query_interval"] == "never"

    command = "show ipv6 pim bsr candidate-rp"
    raw = _capture(command).replace("150", "never")
    candidates = runtime.parse("iosxe", command, raw)["candidate_rps"]
    assert candidates["2001:DB8:1:5::1"]["holdtime"] == "never"


def test_partial_rpf(runtime: Muninn) -> None:
    """Absent interfaces do not erase the RPF neighbor."""
    command = "show ipv6 pim bsr election"
    raw = _capture(command).replace("Tw1/0/25", "-")
    entry = runtime.parse("iosxe", command, raw)["scope_ranges"]["ff00::/8"]
    assert "rpf_interface" not in entry
    assert entry["rpf_neighbor"] == "FE80::CE7F:76FF:FE3D:9A76"


def test_route_placeholders(runtime: Muninn) -> None:
    """Keep timers independent when a route has no incoming interface."""
    command = "show ipv6 mroute"
    raw = _capture(command).replace("Tunnel5", "--").replace("00:04:45", "n/a", 1)
    raw = raw.replace("00:04:45/00:02:47", "00:04:45/")
    route = runtime.parse("iosxe", command, raw)["groups"]["FF07::1"]["sources"]["*"]
    assert "incoming_interface" not in route and "uptime" not in route
    assert route["expires"] == "00:02:47"
    assert route["outgoing_interfaces"]["POS4/0"] == {
        "state": "Forward",
        "uptime": "00:04:45",
    }


def test_route_next_hop_order(runtime: Muninn) -> None:
    """A directly listed interface and its next hops can occur in either order."""
    command = "show ipv6 mroute"
    raw = _capture(command, "002_next_hops")
    row = raw.splitlines()[-1]
    direct = row.replace("NH 100:55:55::55, ", "")
    before = raw.replace(
        "  Inherited Outgoing interface list:\n",
        "  Inherited Outgoing interface list:\n" + direct + "\n",
    )
    assert runtime.parse("iosxe", command, before) == runtime.parse(
        "iosxe", command, raw + direct
    )
