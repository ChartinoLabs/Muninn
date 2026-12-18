"""Exercise multicast row boundaries and wrapped values using real XR captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Share the registry across capture variants."""
    return Muninn()


def _capture(command: str, case: str = "001") -> str:
    directory = (
        Path(__file__).parent / "parsers/cisco_iosxr" / command.replace(" ", "_")
    )
    (capture,) = directory.glob(f"{case}_*/input.txt")
    return capture.read_text()


@pytest.mark.parametrize(
    ("command", "vrf"),
    [
        ("show igmp groups summary", "vpn1"),
        ("show mrib route summary", "vrf_104"),
        ("show pim topology summary", "vpn101"),
        ("show msdp context", "default"),
    ],
)
def test_vrf_sections(runtime: Muninn, command: str, vrf: str) -> None:
    """Additional detail labels and a second VRF leave the first intact."""
    text = _capture(command)
    original = runtime.parse("ios-xr", command, text)["vrfs"][vrf]
    variant = text + "\nExtension: other\n" + text.replace(vrf, "green")
    result = runtime.parse("ios-xr", command, variant)
    assert result["vrfs"] == {vrf: original, "green": original}


def test_mfib_counts(runtime: Muninn) -> None:
    """A global count need not match the number of VRFs displayed."""
    command = "show mfib route summary"
    text = _capture(command).replace("VRFs: 4", "VRFs: 99") + _capture(command, "002")
    result = runtime.parse("ios-xr", command, text)
    assert result["vrf_count"] == 99
    assert result["all_vrfs"]["source_routes"] == 176
    assert result["vrfs"]["vpn1"]["source_routes"] == 44


@pytest.mark.parametrize("command", ["show igmp interface", "show mld interface"])
def test_membership_boundary(runtime: Muninn, command: str) -> None:
    """An RP slot in the next interface name must start a fresh block."""
    text = _capture(command)
    name = "MgmtEth0/RP0/CPU0/0"
    extra = f"\n{name} is up, line protocol is up\n Internet address is "
    address = "fe80::a" if "mld" in command else "192.0.2.1/24"
    entries = runtime.parse("ios-xr", command, text + extra + address)["interfaces"]
    assert entries.pop(name)["address"] == address
    assert entries == runtime.parse("ios-xr", command, text)["interfaces"]
    assert next(iter(entries.values()))["max_query_response_time_seconds"] > 0


def test_igmp_table(runtime: Muninn) -> None:
    """Keep the reported count and the actual rows separately."""
    command = "show igmp summary"
    text = _capture(command) + "\nMgmtEth0/RP0/CPU0/0  2  30"
    result = runtime.parse("ios-xr", command, text)
    assert result["supported_interfaces"] == 9
    assert result["interfaces"]["MgmtEth0/RP0/CPU0/0"]["groups"] == 2


def test_mld_groups(runtime: Muninn) -> None:
    """Each group owns its source rows even without another interface label."""
    text = _capture("show mld groups detail", "002").replace(
        "Local 29", "Local\n     29"
    )
    text += "\nGroup: ff02::d\nUptime: 3d\nSource list is empty"
    result = runtime.parse("ios-xr", "show mld groups ff35::232:2:2:2 detail", text)
    groups = result["interfaces"]["GigabitEthernet0/0/0/0.115"]
    assert groups["ff02::d"] == {"uptime": "3d", "sources": {}}
    source = groups["ff35::232:2:2:2"]["sources"]["fc00::10:255:134:44"]
    assert source["flags"] == ["Local", "29"]


def test_mrib_ipv6(runtime: Muninn) -> None:
    """A wrapped IPv6 route and repeated fields belong to the next source."""
    text = _capture("show mrib route")
    text += """
(2001:db8::1,
    ff3e::/96) RPF nbr: fe80::1
    Flags: C
           RPF
    Flags: P
    MVPN Payload: IPv4
    MVPN Payload: IPv6
    Up: 1d
"""
    groups = runtime.parse("ios-xr", "show mrib ipv6 route", text)["groups"]
    assert groups["236.5.5.5"]["192.168.0.22"]["uptime"] == "00:00:13"
    assert groups["ff3e::/96"]["2001:db8::1"] == {
        "flags": ["C", "RPF", "P"],
        "mvpn_payload": ["IPv4", "IPv6"],
        "rpf_neighbor": "fe80::1",
        "uptime": "1d",
    }


def test_mrib_locations(runtime: Muninn) -> None:
    """A repeated port is distinct by location, even when flags wrap."""
    command = "show mrib route"
    row = "Bundle-Ether1.100 (0/12/CPU0) Flags: F NS, Up: 5d22h"
    other = row.replace("0/12", "0/13").replace("F NS", "F\n      A")
    text = _capture(command).replace(row, row + "\n    " + other + "\n      Flags: P")
    result = runtime.parse("ios-xr", command, text)
    paths = result["groups"]["232.1.1.1"]["172.16.1.2"]["outgoing_interfaces"]
    locations = paths["Bundle-Ether1.100"]["locations"]
    assert locations["0/12/CPU0"]["flags"] == ["F", "NS"]
    assert locations["0/13/CPU0"]["flags"] == ["F", "A", "P"]
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text.replace("0/13", "0/12"))


@pytest.mark.parametrize("located_first", [True, False])
def test_mrib_mixed_paths(runtime: Muninn, located_first: bool) -> None:
    """Located and unlocated rows on one port retain their own state in either order."""
    command = "show mrib route"
    located = "Bundle-Ether1.100 (0/12/CPU0) Flags: F NS, Up: 5d22h"
    unlocated = "Bundle-Ether1.100 Flags: A, Up: 1w3d"
    rows = [located, unlocated] if located_first else [unlocated, located]
    text = _capture(command).replace(located, "\n    ".join(rows))
    result = runtime.parse("ios-xr", command, text)
    paths = result["groups"]["232.1.1.1"]["172.16.1.2"]["outgoing_interfaces"]
    assert paths["Bundle-Ether1.100"] == {
        "flags": ["A"],
        "uptime": "1w3d",
        "locations": {"0/12/CPU0": {"flags": ["F", "NS"], "uptime": "5d22h"}},
    }


def test_mrib_unknown_list(runtime: Muninn) -> None:
    """An unfamiliar list must not extend the outgoing paths."""
    command = "show mrib route"
    text = _capture(command)
    variant = text + "\nOther Interface List\nLoopback0 detail\nFlags: A\nUp: 1d"
    assert runtime.parse("ios-xr", command, variant) == runtime.parse(
        "ios-xr", command, text
    )


def test_pim_interface(runtime: Muninn) -> None:
    """Keep repeated flags, IPv6 addresses and a standalone BFD state."""
    text = _capture("show pim interface detail").replace(
        "B P V", "B\n    P\n    Flags : V"
    )
    text = text.replace("10.16.2.2", "fe80::1").replace("Off/150 ms/3", "Idle", 1)
    text = text.replace("GigabitEthernet0/0/0/0", "MgmtEth0/RP0/CPU0/0")
    result = runtime.parse("ios-xr", "show pim ipv6 interface detail", text)
    entries = result["vrfs"]["default"]
    assert entries["Loopback0"]["primary_address"] == "fe80::1"
    assert entries["Loopback0"]["flags"] == ["B", "P", "V"]
    assert entries["Loopback0"]["bfd_state"] == "Idle"
    assert entries["MgmtEth0/RP0/CPU0/0"]["bfd_interval_ms"] == 150


def test_rpf_tables(runtime: Muninn) -> None:
    """An IPv6 RIB table has independent counters and convergence state."""
    text = _capture("show pim rpf summary")
    text += "\nTable: IPv6-Unicast-blue\nPIM RPF Registrations = 17\nRIB Table pending"
    tables = runtime.parse("ios-xr", "show pim ipv6 rpf summary", text)["tables"]
    assert tables["IPv6-Unicast-blue"] == {"registrations": 17, "rib_state": "pending"}
    assert tables["IPv4-Unicast-default"]["registrations"] == 1


def test_msdp_peer(runtime: Muninn) -> None:
    """An extension state must not replace the session or NSR state."""
    command = "show msdp peer"
    text = _capture(command)
    other = text.replace("10.4.1.1", "face::1").replace("AS 0", "AS 1.20")
    other = other.replace("Description: R1", "Description: second")
    peers = runtime.parse(
        "ios-xr", command, text + other + "\nFeature:\nState: Standby"
    )["peers"]
    assert peers["10.4.1.1"]["description"] == "R1"
    assert peers["face::1"]["as_number"] == "1.20"
    assert peers["face::1"]["state"] == "Listen"


def test_msdp_stats(runtime: Muninn) -> None:
    """Unknown TLV directions cannot overwrite sent or received totals."""
    command = "show msdp statistics peer"
    text = _capture(command).replace("10.229.11.11", "face::1")
    text += "\nTLV Other : 4 total\n 4 keepalives, 0 notifications"
    result = runtime.parse("ios-xr", command, text)
    assert result["vrfs"]["VRF1"]["face::1"]["tlv_sent"]["keepalives"] == 0


def test_msdp_summary(runtime: Muninn) -> None:
    """Keep asdot and IPv6 peer text in their own columns."""
    command = "show msdp summary"
    text = _capture(command).replace("10.4.1.1    0", "face::1    1.10")
    peers = runtime.parse("ios-xr", command, text)["peers"]
    assert peers["face::1"]["as_number"] == "1.10"


def test_sa_flags(runtime: Muninn) -> None:
    """Collect independent group and source flags across line breaks."""
    command = "show msdp sa-cache"
    text = _capture(command).replace(
        "src flags: E, EA, PI", "\nsrc flags: E,\n    EA, PI\nsrc flags: L"
    )
    other = text.replace("10.1.1.10", "face::1").replace("239.1.1.1", "ff05::1")
    other = other.replace("MBGP/AS 200", "MBGP/AS 1.20").replace(
        "SAs recvd 2", "SAs recvd 5"
    )
    groups = runtime.parse("ios-xr", command, text + other)["groups"]
    assert groups["239.1.1.1"]["10.1.1.10"]["rps"]["192.168.1.1"]["sas_received"] == 2
    entry = groups["ff05::1"]["face::1"]["rps"]["192.168.1.1"]
    assert entry["mbgp_as"] == "1.20"
    assert entry["group_flags"] == ["PI"]
    assert entry["source_flags"] == ["E", "EA", "PI", "L"]


def test_sa_rps(runtime: Muninn) -> None:
    """A different advertising RP adds a distinct cache record."""
    command = "show msdp sa-cache"
    text = _capture(command)
    other = text.replace("192.168.1.1", "192.168.1.2").replace(
        "SAs recvd 2", "SAs recvd 7"
    )
    result = runtime.parse("ios-xr", command, text + other)
    rps = result["groups"]["239.1.1.1"]["10.1.1.10"]["rps"]
    assert rps["192.168.1.1"]["sas_received"] == 2
    assert rps["192.168.1.2"]["sas_received"] == 7
    assert "rp" not in rps["192.168.1.1"]
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text + text)


def test_mld_long_source(runtime: Muninn) -> None:
    """The timer columns may follow a long source on the next line."""
    command = "show mld groups detail"
    address = "2001:db8:1111:2222:3333:4444:5555:6666"
    text = _capture(command, "002").replace("fc00::10:255:134:44", address + "\n")
    result = runtime.parse("ios-xr", command, text)
    group = result["interfaces"]["GigabitEthernet0/0/0/0.115"]["ff35::232:2:2:2"]
    assert group["sources"][address]["uptime"] == "07:17:10"


@pytest.mark.parametrize(
    ("command", "header"),
    [
        ("show msdp peer", "MSDP Peer fe80::1"),
        ("show msdp statistics peer", "Peer fe80::1 : AS is"),
        ("show mrib route", "(fe80::1,ff02::1)"),
    ],
)
def test_incomplete_header(runtime: Muninn, command: str, header: str) -> None:
    """A damaged new entry cannot donate values to the preceding one."""
    text = _capture(command) + f"\n{header}\nUp: 3d\nDescription: next"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, text)
