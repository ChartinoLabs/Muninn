"""Edge cases for NX-OS routing, security, and system output."""

from pathlib import Path

import pytest

from muninn import OS, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show mvr members",
        "show ipv6 neighbor",
        "show ip mroute sr umnat",
        "show processes memory shared",
        "show nxsecure log lp00003",
        "show nxsecure policy status",
        "show ip ospf database opaque-area detail vrf all",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Identify unreadable data even after a complete section."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(OS.CISCO_NXOS, command, _capture(command) + "\nbroken row")


def test_duplicate_core(runtime: Muninn) -> None:
    """Two instances survive, but the same instance cannot be overwritten."""
    output = _capture("show cores").replace("2         bgp", "1         bgp")
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(OS.CISCO_NXOS, "show cores", output)


def test_mvr_state(runtime: Muninn) -> None:
    """Keep unfamiliar states and omit the missing VLAN range."""
    output = _capture("show mvr interface").replace(
        "INACTIVE  100-101,340", "DOWN      --"
    )
    result = runtime.parse(OS.CISCO_NXOS, "show mvr interface", output)
    assert result["interfaces"]["Port-channel204"] == {
        "type": "RECEIVER",
        "status": "DOWN",
        "vlan": 204,
    }


def test_msdp_without_peer(runtime: Muninn) -> None:
    """Dotted AS numbers and partial cache entries retain their meaning."""
    output = _capture("show ip msdp sa-cache detail vrf all").split("Peer:")[0]
    result = runtime.parse(
        OS.CISCO_NXOS,
        "show ip msdp sa-cache detail vrf all",
        output.replace("100 ", "1.101 "),
    )
    entries = result["vrfs"]["default"]["entries"]
    assert entries["228.1.1.1"]["172.16.25.2"]["10.106.106.106"] == {
        "asn": "1.101",
        "uptime": "00:02:43",
    }


def test_ipv6_rate(runtime: Muninn) -> None:
    """Preserve the printed bit rate unit."""
    output = _capture("show ipv6 mroute summary vrf all").replace(
        "0.000   bps", "1.500   mbps"
    )
    result = runtime.parse(OS.CISCO_NXOS, "show ipv6 mroute summary", output)
    groups = result["vrfs"]["vxlan-1007"]["groups"]
    source = groups["ff33:0:0:1197::1/128"]["sources"]["2001:180:1:57::1181"]
    assert source["bit_rate_mbps"] == 1.5
    assert "bit_rate_bps" not in source


def test_missing_oif_count(runtime: Muninn) -> None:
    """A placeholder does not remove the receiver's source and group."""
    command = "show ip mroute 225.1.1.7 47.1.1.2 source-tree vrf all"
    output = _capture(command).replace("OIF count: 1", "OIF count: --", 1)
    blue = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["blue"]
    group, source = "225.1.1.7/32", "47.1.1.2/32"
    receivers = blue["routes"][group][source]["extranet"]["receivers"]
    assert receivers["red"][group][source] == {}
    assert receivers["green"][group][source] == {"oif_count": 1}


def test_msdp_blank_cells(runtime: Muninn) -> None:
    """An absent ASN leaves the uptime in its original column."""
    command = "show ip msdp sa-cache detail vrf all"
    output = _capture(command).replace("100 ", "    ")
    cache = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["default"]
    entry = cache["entries"]["228.1.1.1"]["172.16.25.2"]["10.106.106.106"]
    assert "asn" not in entry and entry["uptime"] == "00:02:43"


def test_empty_msdp_cache(runtime: Muninn) -> None:
    """Keep a VRF that explicitly reports zero entries."""
    command = "show ip msdp sa-cache detail vrf all"
    output = _capture(command).split("172.16.25.2")[0].replace("1 entries", "0 entries")
    cache = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["default"]
    assert cache == {"total_entries": 0, "entries": {}}


def test_mvr_blank_range(runtime: Muninn) -> None:
    """Keep the VLAN when neither mask nor count is present."""
    command = "show mvr groups"
    output = _capture(command).replace("/28", "   ")
    vlans = runtime.parse(OS.CISCO_NXOS, command, output)["vlans"]
    assert vlans["101"]["228.1.2.240"] == {"group_end": "228.1.2.255"}


def test_mvr_omitted_columns(runtime: Muninn) -> None:
    """Blank cells keep their positions next to full-width and wrapped ports."""
    command = "show mvr interface"
    output = _capture(command).replace("Po10         ", "Ethernet1/101")
    output = output.replace("Po201", "Port-channel2010\n     ")
    output = output.replace("SOURCE    ACTIVE", "          ACTIVE", 1)
    output = output.replace("INACTIVE  ", "          ")
    ports = runtime.parse(OS.CISCO_NXOS, command, output)["interfaces"]
    assert ports["Ethernet1/101"] == {
        "vlan": 100,
        "status": "ACTIVE",
        "mvr_vlan": "100-101",
    }
    assert ports["Port-channel2010"]["vlan"] == 201
    assert "status" not in ports["Port-channel204"]
    assert ports["Port-channel204"]["mvr_vlan"] == "100-101,340"


def test_mvr_members_without_status(runtime: Muninn) -> None:
    """A wrapped list still includes the first member after an empty status."""
    command = "show mvr members"
    output = _capture(command).replace("ACTIVE", "      ", 1)
    output = output.replace("Po203 Po205", "Po203\n" + " " * 34 + "Po205")
    members = runtime.parse(OS.CISCO_NXOS, command, output)["vlans"]["100"]
    assert members["230.1.1.1"] == {
        "members": [f"Port-channel{n}" for n in (201, 202, 203, 205, 206)]
    }


def test_touching_mvr_columns(runtime: Muninn) -> None:
    """A full-width type or status can touch the next cell."""
    command = "show mvr interface"
    output = _capture(command).replace("SOURCE    ACTIVE    ", "NEWROLE123STARTINGUP")
    ports = runtime.parse(OS.CISCO_NXOS, command, output)["interfaces"]
    assert ports["Port-channel10"] == {
        "vlan": 100,
        "type": "NEWROLE123",
        "status": "STARTINGUP",
        "mvr_vlan": "100-101",
    }


def test_ipv6_addresses(runtime: Muninn) -> None:
    """Accept a full-width address and a wrapped address in the same VRF."""
    command = "show ipv6 neighbor"
    output = _capture(command).replace("2001:db8:2::3   ", "2001:db8:2::abcd")
    output = output.replace("2001:db8:2::4", "2001:db8:2:3:4:5:6:7\n             ")
    neighbors = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["default"][
        "neighbors"
    ]
    assert neighbors["2001:db8:2::abcd"]["Ethernet1/46"]["age"] == "00:00:10"
    assert neighbors["2001:db8:2:3:4:5:6:7"]["Ethernet1/46"]["age"] == "00:00:05"


@pytest.mark.parametrize(
    "source",
    ["2001:180:1:57:1234::1", "2001:db8:1234:5678:9abc:1234:5678:abcd\n" + " " * 21],
)
def test_long_mroute_source(runtime: Muninn, source: str) -> None:
    """Separate a long IPv6 source from its packet counter."""
    command = "show ipv6 mroute summary vrf all"
    output = _capture(command).replace("2001:180:1:57::1181  ", source)
    groups = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["vxlan-1007"][
        "groups"
    ]
    assert groups["ff33:0:0:1197::1/128"]["sources"][source.strip()]["packets"] == 968


def test_policy_history(runtime: Muninn) -> None:
    """Keep event order and process paths when optional columns are empty."""
    command = "show nxsecure log lp00003"
    output = _capture(command).replace("20 events", "-- events")
    output = output.replace("/usr/bin/strace", "", 1).replace(
        "monitor       /usr/bin/my", "              /usr/bin/my"
    )
    result = runtime.parse(OS.CISCO_NXOS, command, output)
    assert "history_limit" not in result
    events = result["events"]
    assert [event["sno"] for event in events] == list(range(1, 8))
    assert "process" not in events[0] and events[0]["mode"] == "monitor"
    assert "mode" not in events[-1] and events[-1]["process"] == "/usr/bin/my process"


@pytest.mark.parametrize("suffix", ["", "-long\n" + " " * 35])
def test_policy_name(runtime: Muninn, suffix: str) -> None:
    """Full-width and wrapped names leave the package intact."""
    command = "show nxsecure policy status"
    name = "n" * 25 + suffix
    output = _capture(command).replace("infra-2-ptrace           ", name)
    policy = runtime.parse(OS.CISCO_NXOS, command, output)["policies"]["lp00003"]
    assert policy["name"] == name.strip()
    assert policy["package"] == "lp00003.cve-xxxlp00003-v1.lps"


def test_summary_process_without_areas(runtime: Muninn) -> None:
    """Keep an empty process separate from the following process."""
    command = "show ip ospf database summary detail vrf all"
    output = _capture(command).replace("Metric: 41", "Metric: --", 1)
    header = output.splitlines()[2]
    output = output.replace(
        header, header.replace("ID 1 VRF", "ID 2 VRF") + "\n" + header
    )
    processes = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["default"][
        "processes"
    ]
    assert processes["2"] == {"router_id": "10.36.3.3"}
    summary = processes["1"]["areas"]["0.0.0.0"]["summary"]
    assert summary["10.64.4.4"]["10.36.3.3"]["tos_metrics"] == {"0": {}}


def test_opaque_length(runtime: Muninn) -> None:
    """Preserve sub-TLV bytes when length is a placeholder."""
    command = "show ip ospf database opaque-area detail vrf all"
    output = _capture(command).replace("Length = 4", "Length = N/A")
    output = output.replace("Priority 0 : 93750000", "Priority 0 : --")
    process = runtime.parse(OS.CISCO_NXOS, command, output)["vrfs"]["default"][
        "processes"
    ]["1"]
    lsas = process["areas"]["0.0.0.0"]["opaque_area"]
    link = lsas["10.1.0.1"]["10.4.1.1"]["links"]["10.1.4.4"]["10.1.4.1"]
    assert link["unknown_sub_tlvs"]["32770"] == {"value": "00 00 00 01"}
    assert link["priorities"]["0"] == {}
    assert link["priorities"]["1"] == {"value": 93750000}


@pytest.mark.parametrize("suffix", ["", "-long\n" + " " * 24])
def test_segment_columns(runtime: Muninn, suffix: str) -> None:
    """Preserve component boundaries and right-aligned counters."""
    command = "show processes memory shared"
    name = "a" * 24 + suffix
    output = _capture(command).replace("smm                     ", name)
    output = output.replace("132224", "      ").replace("(1572868)", "(--)")
    components = runtime.parse(OS.CISCO_NXOS, command, output)["components"]
    assert components[name.strip()]["0x700000000000"]["ref_count"] == 53
    cli = components["cli"]["0x700000101000"]
    assert "used_kbytes" not in cli and cli["available_kbytes"] == 72580
    assert "parenthesized_size_kbytes" not in components["urib"]["0x700014d04000"]


@pytest.mark.parametrize("suffix", ["", "-long\n" + " " * 40])
def test_core_columns(runtime: Muninn, suffix: str) -> None:
    """Keep dates separate from blank PIDs and long process names."""
    command = "show cores"
    name = "p" * 17 + suffix
    output = (
        _capture(command)
        .replace("8083", "    ", 1)
        .replace("2         bgp              ", "2         " + name)
    )
    cores = runtime.parse(OS.CISCO_NXOS, command, output)["vdcs"]["1"]["27"]
    assert "pid" not in cores["1"] and cores["1"]["date"] == "2020-08-17 18:00:56"
    assert cores["2"]["process_name"] == name.strip() and cores["2"]["pid"] == 8083


def test_short_policy_after_bad_row(runtime: Muninn) -> None:
    """A row with two blank modes cannot complete an unrelated line."""
    command = "show nxsecure policy status"
    output = _capture(command).replace("enforce  enforce  3", "                  3")
    output = output.replace("lp00003   ", "broken row\nlp00003   ", 1)
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(OS.CISCO_NXOS, command, output)


def test_opaque_echo_and_banner(runtime: Muninn) -> None:
    """An initial prompt and a collection banner can both precede the LSAs."""
    command = "show ip ospf database opaque-area detail vrf all"
    directory = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    output = (directory / "002_processes/input.txt").read_text()
    result = runtime.parse(OS.CISCO_NXOS, command, f"P1# {command}\n{output}\nP1#")
    assert set(result["vrfs"]["default"]["processes"]) == {"1", "2"}


@pytest.mark.parametrize(
    "command",
    [
        "show ip msdp sa-cache detail vrf all",
        "show ip ospf database summary detail vrf all",
        "show ip ospf database opaque-area detail vrf all",
        "show ipv6 neighbor",
    ],
)
def test_unverified_vrf_forms(runtime: Muninn, command: str) -> None:
    """Limit registration to the forms supported by the captured command echoes."""
    variant = (
        command.removesuffix(" vrf all")
        if command.endswith(" all")
        else command + " vrf blue"
    )
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            OS.CISCO_NXOS, variant, _capture(command).replace(command, variant)
        )
