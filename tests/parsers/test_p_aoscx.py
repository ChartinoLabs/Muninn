"""Exercise AOS-CX variants and errors by changing captured rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "aruba_aoscx"


def _capture(command: str) -> str:
    return next((_ROOT / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "folder", sorted(p for p in _ROOT.iterdir() if p.is_dir()), ids=lambda p: p.name
)
def test_unreadable_row(runtime: Muninn, folder: Path) -> None:
    """An unexpected row cannot silently truncate a section or table."""
    command = folder.name.replace("_", " ")
    raw = _capture(command)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("aoscx", command, raw + "\nunreadable row\n")


def test_bgp_states(runtime: Muninn) -> None:
    """Keep dotted AS numbers, new states, and absent counters distinct."""
    command = "show bgp all-vrfs all summary"
    raw = _capture(command).replace("4290020685", "1.101")
    raw = raw.replace(
        "0       0       00h:00m:00s  Idle", "-       0       never  Active"
    )
    summary = runtime.parse("aos-cx", command, raw)["vrfs"]["default"]
    peer = summary["address_families"]["IPv4 Unicast"]["neighbors"]["10.252.13.2"]
    assert peer["remote_as"] == summary["local_as"] == "1.101"
    assert peer["state"] == "Active"
    assert peer["up_down_time"] == "never"
    assert "messages_received" not in peer
    assert peer["messages_sent"] == 0
    with pytest.raises(ParseError, match="maybe"):
        runtime.parse("aoscx", command, raw.replace("No", "maybe"))


def test_bfd_down(runtime: Muninn) -> None:
    """A down session may have a different protocol or no echo information."""
    command = "show bfd all-vrfs"
    raw = _capture(command).replace("enabled  up           bgp", "- down ospf")
    session = runtime.parse("aoscx", command, raw)["vrfs"]["default"]["1"]
    assert session["state"] == "down"
    assert session["protocol"] == "ospf"
    assert "echo" not in session


def test_lldp_port_identity(runtime: Muninn) -> None:
    """Two links to the same chassis on one port retain both remote IDs."""
    command = "show lldp neighbor-info detail"
    raw = _capture("show lldp neighbors-info detail").replace("2/1/1", "1/1/1")
    port = runtime.parse("aoscx", command, raw)["interfaces"]["1/1/1"]
    assert set(port["neighbors"]["70:3a:0e:cd:41:fe"]) == {
        "70:3a:0e:cd:41:fe",
        "70:3a:0e:cd:41:ff",
    }
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("aoscx", command, raw.replace(":41:ff", ":41:fe"))
    with pytest.raises(ParseError, match="invalid"):
        runtime.parse("aoscx", command, raw.replace("true", "invalid", 1))


def test_route_identity(runtime: Muninn) -> None:
    """Only an identical VRF, prefix, and forwarding target repeats a path."""
    command = "show ip route all-vrfs"
    raw = _capture(command)
    other = raw.split("10.252.14.109/32")[0].split("[distance/metric]")[1]
    result = runtime.parse("aoscx", command, raw + other.replace("default", "red"))
    assert len(result["vrfs"]["red"]["0.0.0.0/0"]) == 2
    split = raw.replace(
        "\tvia  172.25.0.185", "0.0.0.0/0, vrf default\n\tvia  172.25.0.185"
    )
    assert runtime.parse("aoscx", command, split) == runtime.parse(
        "aoscx", command, raw
    )
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("aoscx", command, raw.replace("172.25.0.185", "172.25.0.189", 1))


def test_blank_vlan_name(runtime: Muninn) -> None:
    """A missing VLAN name must leave the following columns in place."""
    raw = _capture("show vlan").replace("DEFAULT_VLAN_1", " " * len("DEFAULT_VLAN_1"))
    vlan = runtime.parse("aoscx", "show vlan", raw)["vlans"]["1"]
    assert "name" not in vlan
    assert vlan["status"] == "up"
    assert vlan["interfaces"] == ["1/1/34-1/1/52"]


@pytest.mark.parametrize(
    "folder", sorted(p for p in _ROOT.iterdir() if p.is_dir()), ids=lambda p: p.name
)
def test_terminal_prompts(runtime: Muninn, folder: Path) -> None:
    """Only the command echo and final prompt are outside the reply."""
    command = folder.name.replace("_", " ")
    raw = _capture(command)
    body = raw.split("\n", 1)[1] if "lldp" in command else raw
    wrapped = f"sw# {command}\n{body}\nsw#".replace("\n", "\r\n")
    assert runtime.parse("aoscx", command, wrapped) == runtime.parse(
        "aoscx", command, raw
    )


def test_arp_incomplete(runtime: Muninn) -> None:
    """An unresolved MAC leaves the port and state aligned without a footer."""
    command = "show arp all-vrfs"
    raw = _capture(command).split("Total Number")[0]
    raw = raw.replace("d4:e8:80:af:05:7f", " " * 17).replace("reachable", "pending  ")
    result = runtime.parse("aoscx", command, raw)
    assert "total_entries" not in result
    assert result["vrfs"]["default"]["172.25.0.185"] == {
        "state": "pending",
        "port": "1/1/28",
        "physical_port": "1/1/28",
    }


def test_bfd_blank_columns(runtime: Muninn) -> None:
    """Echo and protocol may both be blank on a session."""
    command = "show bfd all-vrfs"
    raw = _capture(command).replace("enabled  up", "         up").replace("bgp", "")
    entry = runtime.parse("aoscx", command, raw)["vrfs"]["default"]["1"]
    assert entry["state"] == "up"
    assert "echo" not in entry and "protocol" not in entry


def test_bgp_blank_columns_and_wrap(runtime: Muninn) -> None:
    """Separate idle states from admin status and keep wrapped neighbors intact."""
    command = "show bgp all-vrfs all summary"
    raw = _capture(command).replace("Idle          Up", "Idle (Admin)")
    raw = raw.replace("116314", " " * 6).replace(
        "Established   Up", "Idle (Admin)  Up", 1
    )
    raw = raw.replace("02m:02w:06d  Established", "             Idle (Admin) ", 1)
    addr = "2001:db8:1234:5678::1"
    raw = raw.replace("172.18.174.17   ", addr + "\n                 ")
    families = runtime.parse("aoscx", command, raw)["vrfs"]["default"][
        "address_families"
    ]
    peers = families["IPv4 Unicast"]["neighbors"]
    assert peers["10.252.13.2"]["state"] == "Idle (Admin)"
    assert "admin_status" not in peers["10.252.13.2"]
    assert "messages_received" not in peers["172.25.0.1"]
    assert peers["172.25.0.1"]["state"] == "Idle (Admin)"
    assert peers["172.25.0.1"]["messages_sent"] == 133774
    assert families["L2VPN EVPN"]["neighbors"][addr]["remote_as"] == "4290000000"
    assert "up_down_time" not in families["L2VPN EVPN"]["neighbors"][addr]


def test_interface_blank_counters(runtime: Muninn) -> None:
    """Keep both directions distinct from each other and the printed total."""
    raw = (_ROOT / "show_interface/002_native/input.txt").read_text()
    raw = raw.replace("39673355", " " * 8).replace("24608471", " " * 8)
    stats = runtime.parse("aoscx", "show interface", raw)["interfaces"]["1/1/1"][
        "statistics"
    ]
    assert "packets" not in stats["tx"] and "unicast" not in stats["rx"]
    assert stats["total"]["packets"] == 64285454
    assert stats["tx"]["unicast"] == 25244890

    raw = (_ROOT / "show_interface/004_rate_limits/input.txt").read_text()
    raw = raw.replace(
        "Utilization %                    0.00", "Utilization %" + " " * 24, 1
    )
    rates = runtime.parse("aoscx", "show interface", raw)["interfaces"]["1/1/1"][
        "rates"
    ]
    assert "utilization_percent" not in rates["rx"]
    assert rates["tx"]["utilization_percent"] == 0.0


def test_dom_optional_type(runtime: Muninn) -> None:
    """A missing type leaves measurements intact and extra rows still raise."""
    command = "show interface dom detail"
    raw = _capture(command).replace("Type: SFP+SR", "")
    optic = runtime.parse("aoscx", command, raw)["interfaces"]["1/1/34"]
    assert "type" not in optic and optic["temperature_c"]["value"] == 23.6
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse(
            "aoscx",
            command,
            raw.replace(
                "% No DOM information available",
                "% No DOM information available\nbad row",
            ),
        )


def test_route_missing_distance(runtime: Muninn) -> None:
    """A slash inside the distance placeholder is part of that cell."""
    command = "show ip route all-vrfs"
    raw = _capture(command).replace("[20/0]", "[N/A/0]")
    paths = runtime.parse("aoscx", command, raw)["vrfs"]["default"]["0.0.0.0/0"]
    assert paths["172.25.0.189"] == {"metric": 0, "protocol": "bgp"}


def test_lldp_missing_port(runtime: Muninn) -> None:
    """A placeholder cannot identify a local LLDP port."""
    command = "show lldp neighbors-info detail"
    with pytest.raises(ParseError, match="Port"):
        runtime.parse("aoscx", command, _capture(command).replace("1/1/1", "-", 1))


def test_mac_blank_columns(runtime: Muninn) -> None:
    """An absent timer and blank forwarding fields leave the VLAN and MAC intact."""
    command = "show mac-address-table"
    raw = _capture(command).split("\n", 1)[1].replace("lag100", "", 1)
    raw = raw.replace("dynamic", " " * 7, 2)
    result = runtime.parse("aoscx", command, raw)
    assert "mac_age_time_seconds" not in result
    assert result["vlans"]["1"]["88:3a:30:a3:86:80"] == {}
    assert result["vlans"]["10"]["90:e2:ba:28:0d:f1"] == {"port": "lag100"}


def test_ntp_wrapped_peer(runtime: Muninn) -> None:
    """Keep the selection marker when a long name wraps."""
    command = "show ntp associations"
    name = "clock.example.test"
    raw = _capture(command).replace("+ 2 10.0.0.2 ", f"- 2 {name}\n                ")
    peer = runtime.parse("aoscx", command, raw)["associations"]["2"]
    assert peer["name"] == name and peer["marker"] == "-"
    assert peer["remote"] == "10.0.0.2"


@pytest.mark.parametrize("name", ["Office  A", "N" * 34])
def test_vlan_full_name(runtime: Muninn, name: str) -> None:
    """Spaces within a name and a blank reason cannot shift status."""
    raw = _capture("show vlan").replace("DEFAULT_VLAN_1".ljust(34), name.ljust(34))
    raw = raw.replace("ok", "  ", 1)
    vlan = runtime.parse("aoscx", "show vlan", raw)["vlans"]["1"]
    assert vlan["name"] == name and vlan["status"] == "up"
    assert "reason" not in vlan


def test_vrf_missing_status(runtime: Muninn) -> None:
    """A management interface without a reported status still belongs to its VRF."""
    raw = _capture("show vrf").replace("1/1/9                    down", "mgmt")
    ports = runtime.parse("aoscx", "show vrf", raw)["vrfs"]["default"]["interfaces"]
    assert ports["mgmt"] == {}


def test_vsf_partial_peer(runtime: Muninn) -> None:
    """Only reported peer fields belong to a link."""
    command = "show vsf detail"
    raw = (
        _capture(command)
        .replace("Up, connected", "-, connected")
        .replace("member 2,", "member -,")
    )
    members = runtime.parse("aoscx", command, raw)["members"]
    assert members["1"]["links"]["1"] == {"peer_link": "1"}
