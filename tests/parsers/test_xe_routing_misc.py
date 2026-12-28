"""Regression tests for IOS-XE routing and IP reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "row"),
    [
        ("show ip rip database", "[3] via"),
        ("show ipv6 rip", "Redistributing protocol"),
        ("show ipv6 rip database", "expires in"),
        ("show ipv6 protocols", "Maximum hopcount"),
        ("show ip static route", "M              [3/0]"),
        ("show ipv6 static detail", "Resolves to"),
        ("show ip route multicast", "C        1.2.3.0"),
        ("show ipv6 routers", "Valid lifetime"),
        ("show track ip route", "Route Map"),
        ("show ip policy", "Gi5"),
        ("show ip aliases", "10.169.197.94"),
        ("show ip sockets", "0.0.0.0"),
        ("show ip ports all", "tcp   192.168.1.3"),
        ("show ipv6 traffic", "0 sa policy"),
    ],
)
def test_invalid_row(command: str, row: str) -> None:
    """An unreadable row cannot disappear between other entries."""
    text = _capture(command).replace(row, "bad row", 1)
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, text)


def test_link_local_scope() -> None:
    """The same router can appear on two links but cannot repeat on one."""
    command = "show ipv6 routers"
    raw = _capture(command)
    output = raw + raw.replace("Vlan100", "Vlan200")
    assert set(Muninn.parse("iosxe", command, output)["interfaces"]) == {
        "Vlan100",
        "Vlan200",
    }
    with pytest.raises(ParseError, match="Duplicate.*FE80"):
        Muninn.parse("iosxe", command, raw + raw)


def test_track_state() -> None:
    """Retain an unfamiliar state even without the first hop."""
    command = "show track ipv6 route"
    text = _capture(command).split("First-hop")[0].replace("Up", "Pending")
    track = Muninn.parse("iosxe", command, text)["tracks"]["3"]
    assert track["state"] == "Pending"
    assert "first_hop_interface" not in track


def test_dotted_as() -> None:
    """AS numbers stay strings in headers and redistribution entries."""
    text = _capture("show ipv6 protocols").replace("65003", "1.101")
    protocols = Muninn.parse("iosxe", "show ipv6 protocols", text)["protocols"]
    assert protocols["bgp 1.101"]["instance"] == "1.101"
    assert protocols["ospf 1"]["redistribution"]["bgp 1.101"]["instance"] == "1.101"


def test_rip_path_expiration() -> None:
    """Distinguish a timer that never expires from a missing timer."""
    command = "show ipv6 rip database"
    text = (
        _capture(command)
        .replace("179 secs", "never secs")
        .replace("173 secs", "- secs")
    )
    routes = Muninn.parse("iosxe", command, text)["vrfs"]["Default VRF"]["routes"]
    paths = routes["2001:DB8:1:3::/64"]["next_hops"]["GigabitEthernet3.100"]
    assert paths["FE80::F816:3EFF:FEFF:1E3D"]["expires_in_seconds"] == "never"
    paths = routes["2001:DB8:2223:2223::/64"]["next_hops"]["GigabitEthernet2.100"]
    assert "expires_in_seconds" not in paths["FE80::F816:3EFF:FE7B:437"]


@pytest.mark.parametrize(
    "command",
    [
        "show track ip route",
        "show ip route multicast",
        "show ip route multicast vrf foo topology test 10.0.0.0",
        "show ipv6 routers",
    ],
)
def test_prompts(command: str) -> None:
    """Ignore a prompted command, CRLF endings, and a final prompt."""
    raw = _capture(command)
    text = f"R1>{command}\n{raw}\nR1>".replace("\n", "\r\n")
    assert Muninn.parse("iosxe", command, text) == Muninn.parse("iosxe", command, raw)


def test_unfiltered_track_keeps_legacy_behavior() -> None:
    """Keep unfiltered tracks tolerant of unfamiliar details."""
    raw = _capture("show track ip route").replace(
        "Track 2", "Unrecognized detail\nTrack 2"
    )
    tracks = Muninn.parse("iosxe", "show track", "banner\n" + raw)["tracks"]
    assert tracks["1"]["first_hop_interface_state"] == "Loopback20"
    assert tracks["2"]["state"] == "Down"
    partial = raw.replace("4 changes", "- changes").replace("up 10", "up --")
    legacy = Muninn.parse("iosxe", "show track", partial)["tracks"]
    assert "last_change" not in legacy["1"] and "threshold_down" not in legacy["2"]
    with pytest.raises(ParseError, match="Unrecognized detail"):
        Muninn.parse("iosxe", "show track ip route", raw)


def test_unicast_vrf_named_multicast() -> None:
    """A table name alone must not enable multicast validation."""
    raw = _capture("show ip route multicast") + "\nUnrecognized detail"
    result = Muninn.parse("iosxe", "show ip route", raw)
    assert result["vrf"] == "multicast"
    assert "subnet_summaries" not in result


def test_multicast_paths() -> None:
    """Handle wrapped paths and reject garbage or orphaned continuations."""
    command = "show ip route multicast"
    raw = _capture(command)
    text = raw.replace("2 subnets", "- subnets").replace(" [1/0]", "\n    [N/A/0]")
    table = Muninn.parse("iosxe", command, text)
    assert "subnets" not in table["subnet_summaries"]["1.0.0.0/8"]
    hop = table["routes"]["10.1.1.0/24"]["next_hops"][0]
    assert "admin_distance" not in hop and hop["metric"] == 0
    for bad in (
        raw.replace("[1/0]", "bad [1/0]"),
        raw.replace("S   +    10.1.1.0", "    "),
    ):
        with pytest.raises(ParseError, match="via 1.2.3.5"):
            Muninn.parse("iosxe", command, bad)


def test_policy_column() -> None:
    """Keep blank, full, and wrapped interface rows separate."""
    command = "show ip policy"
    raw = _capture(command).replace(
        "Gi5            AAA",
        "Gi5\nGi1/0/12345.999AAA\nGigabitEthernet1/0/1\n               BBB",
    )
    with pytest.raises(ParseError, match="Gi7"):
        Muninn.parse("iosxe", command, raw + "\n               Gi7")
    assert Muninn.parse("iosxe", command, raw)["interfaces"] == {
        "GigabitEthernet5": {},
        "GigabitEthernet1/0/12345.999": {"route_map": "AAA"},
        "GigabitEthernet1/0/1": {"route_map": "BBB"},
    }


def test_traffic_readings() -> None:
    """Use ordered readings even when a counter occurs only once."""
    command = "show ipv6 traffic"
    raw = (
        _capture(command)
        .replace("0 hopcount", "7 hopcount", 1)
        .replace("0 sa policy", "- sa policy")
    )
    group = Muninn.parse("iosxe", command, raw)["protocols"]["ICMP"]["groups"]["rcvd"]
    assert group["counters"]["hopcount_expired"] == [7, 0]
    assert group["counters"]["input"] == [2]
    assert "sa_policy" not in group["unreach"]


def test_optional_track_counters() -> None:
    """Keep the other values on a line containing a missing number."""
    command = "show track ip route"
    raw = (
        _capture(command)
        .replace("4 changes", "- changes")
        .replace("down 255", "down N/A")
    )
    tracks = Muninn.parse("iosxe", command, raw)["tracks"]
    assert "change_count" not in tracks["1"] and tracks["1"]["last_change"] == "2d01h"
    assert "threshold_down" not in tracks["2"] and tracks["2"]["threshold_up"] == 10


def test_protocol_settings() -> None:
    """Preserve text versions and report bad data following an empty list."""
    command = "show ipv6 protocols"
    raw = (
        _capture(command)
        .replace("64bit", "64")
        .replace("K1=1", "K1=-")
        .replace("1 normal", "-- normal")
        .replace("path: 16", "path: N/A")
    )
    protocols = Muninn.parse("iosxe", command, raw)["protocols"]
    eigrp = protocols["eigrp 20"]
    assert eigrp["metric_version"] == "64"
    assert "K1" not in eigrp["metric_weights"]
    assert "maximum_path" not in eigrp["topologies"]["0"]
    assert "normal" not in protocols["ospf 1"]["number_of_areas"]
    with pytest.raises(ParseError, match="bad row"):
        Muninn.parse("iosxe", command, raw + "\nbad row")


def test_static_tables() -> None:
    """Reset the prefix when another VRF repeats the code legend."""
    command = "show ip static route"
    raw = _capture(command)
    second = raw.replace("for default", "for blue").replace("[1/0]", "[-/0]")
    tables = Muninn.parse("iosxe", command, raw + "\n" + second)["vrfs"]
    assert tables["default"]["routes"]["10.1.1.0/24"][0]["admin_distance"] == 1
    assert "admin_distance" not in tables["blue"]["routes"]["10.1.1.0/24"][0]


def test_static_detail() -> None:
    """Keep object IDs and distinguish a short interface from an address."""
    command = "show ipv6 static detail"
    raw = (
        _capture(command)
        .replace("is Up", "is -")
        .replace("GigabitEthernet0/3", "Fa0")
        .replace("max depth 1", "max depth -")
        .replace("tag 100", "tag -")
    )
    routes = Muninn.parse("iosxe", command, raw)["vrfs"]["default"]["routes"]
    paths = routes["2001:2:2:2::2/128"]
    assert paths[2]["tracked_objects"] == {"1": {}}
    assert "tag" not in paths[2] and "max_depth" not in paths[0]
    assert routes["2001:3:3:3::3/128"][0]["outgoing_interface"] == "FastEthernet0"


def test_rip_missing_fields() -> None:
    """Retain next hops without a metric, interface, or expiry timer."""
    command = "show ip rip database"
    raw = _capture(command).replace(
        "[1] via 10.1.3.3, 00:00:05, GigabitEthernet3.100",
        "[-] via 10.1.3.3, 00:00:05,",
    )
    route = Muninn.parse("iosxe", command, raw)["routes"]["10.2.3.0/24"]
    assert route["next_hops"][0] == {"next_hop": "10.1.3.3", "age": "00:00:05"}
    command = "show ipv6 rip database"
    raw = (
        _capture(command)
        .replace("metric 2", "metric -")
        .replace(", expires in 179 secs", "")
    )
    route = Muninn.parse("iosxe", command, raw)["vrfs"]["Default VRF"]["routes"][
        "2001:DB8:1:3::/64"
    ]
    assert "metric" not in route
    assert route["next_hops"]["GigabitEthernet3.100"]["FE80::F816:3EFF:FEFF:1E3D"] == {}


def test_router_flags() -> None:
    """Retain an advertised prefix when the flags are absent."""
    command = "show ipv6 routers"
    raw = (
        _capture(command).replace(" onlink autoconfig", "").replace("MTU=1500", "MTU=-")
    )
    router = Muninn.parse("iosxe", command, raw)["interfaces"]["Vlan100"][
        "FE80::A653:EFF:FE46:CC5"
    ]
    assert "mtu" not in router and router["hops"] == 64
    assert "flags" not in router["prefixes"]["2020:1::/64"]


@pytest.mark.parametrize(
    ("command", "old", "new", "missing"),
    [
        ("show ipv6 rip", "pid 635", "pid -", "pid"),
        (
            "show ipv6 rip",
            "expire after 180",
            "expire after N/A",
            "expire_after_seconds",
        ),
        ("show ip sockets", "211   0", "211   --", "tty"),
        ("show ip ports all", "0/[IOS] Unknown", "-/[IOS] Unknown", "pid"),
    ],
)
def test_missing_numbers(command: str, old: str, new: str, missing: str) -> None:
    """Omit only the unavailable field on the first entry."""
    raw = _capture(command)
    result = Muninn.parse("iosxe", command, raw.replace(old, new, 1))
    expected = Muninn.parse("iosxe", command, raw)
    entry = expected
    while missing not in entry:
        entry = next(iter(entry.values()))
    del entry[missing]
    assert result == expected


@pytest.mark.parametrize(
    ("base", "suffix"),
    [
        ("show ipv6 routers", "vrf blue detail"),
        ("show ipv6 protocols", "vrf blue"),
        ("show ip route multicast", "vrf blue"),
        ("show ip route multicast", "topology test"),
        ("show ip route multicast", "topology test static"),
        ("show ip route multicast", "vrf blue topology test static"),
        ("show ip route multicast", "10.0.0.0"),
    ],
)
def test_unproven_forms(base: str, suffix: str) -> None:
    """Do not advertise variants unsupported by the captures."""
    command = f"{base} {suffix}"
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", command, f"R1#{command}\n{_capture(base)}")
