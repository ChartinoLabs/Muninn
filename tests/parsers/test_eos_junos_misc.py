"""Edge cases derived from the EOS, Junos, and PAN-OS captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(os: str, command: str) -> str:
    directory = Path(__file__).parent / os / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


_commands = pytest.mark.parametrize(
    ("os", "command"),
    [
        ("arista_eos", "bash df -h"),
        ("arista_eos", "show bgp evpn summary"),
        ("arista_eos", "show boot-config"),
        ("arista_eos", "show interfaces transceiver hardware"),
        ("arista_eos", "show module"),
        ("arista_eos", "show processes top once"),
        ("juniper_junos", "show ethernet-switching interfaces"),
        ("juniper_junos", "show ethernet-switching table"),
        ("paloalto_panos", "show interface all"),
        ("paloalto_panos", "show lacp aggregate-ethernet all"),
        ("paloalto_panos", "show lldp neighbors all"),
        ("paloalto_panos", "show routing resource"),
    ],
)


@_commands
def test_terminal_output(runtime: Muninn, os: str, command: str) -> None:
    """Keep the same values with an echo, CRLF, and a final prompt."""
    output = _capture(os, command)
    terminal = f"admin@sw> {command}\n{output}\nadmin@sw>".replace("\n", "\r\n")
    assert runtime.parse(os, command, terminal) == runtime.parse(os, command, output)


@_commands
def test_unreadable_row(runtime: Muninn, os: str, command: str) -> None:
    """Reject a malformed row after valid data and identify it."""
    output = _capture(os, command).split("{master:0}")[0]
    with pytest.raises(ParseError, match="ValueError: .*bad-row"):
        runtime.parse(os, command, output + "\nbad-row")


def test_idle_peer(runtime: Muninn) -> None:
    """An idle peer can lack both prefix counts and have a dotted AS."""
    command = "show bgp evpn summary"
    output = _capture("arista_eos", command).replace("65001", "1.101")
    output = output.replace("00:04:09 Estab  0      0", "never Idle", 1)
    result = runtime.parse("arista_eos", command, output)
    peer = result["vrfs"]["default"]["neighbors"]["10.0.250.11"]
    assert peer["state"] == "Idle"
    assert peer["up_down"] == "never"
    assert peer["remote_as"] == "1.101"
    assert "prefix_received" not in peer and "prefix_accepted" not in peer


def test_repeated_mac(runtime: Muninn) -> None:
    """Keep distinct logical interfaces and reject exact duplicates."""
    command = "show ethernet-switching table"
    output = _capture("juniper_junos", command)
    row = next(line for line in output.splitlines() if "ae3.0" in line)
    extra = row.replace("ae3.0", "ae4.0")
    result = runtime.parse(
        "juniper_junos", command, output.replace(row, row + "\n" + extra)
    )
    vlans = result["routing_instances"]["default-switch"]["vlans"]
    assert set(vlans["Vlan2"]["bc:ac:0a:ca:ca:30"]) == {"ae3.0", "ae4.0"}
    with pytest.raises(ParseError, match="Duplicate MAC"):
        runtime.parse("juniper_junos", command, output.replace(row, row + "\n" + row))


def test_unbundled_port(runtime: Muninn) -> None:
    """Keep member state when a partner port row is missing."""
    command = "show lacp aggregate-ethernet all"
    output = _capture("paloalto_panos", command).replace(
        "yes  Current", "no   Expired", 1
    )
    lines = [line for line in output.splitlines() if not line.startswith("Partner ")]
    result = runtime.parse("paloalto_panos", command, "\n".join(lines))
    member = result["ae_groups"]["ae1"]["members"]["ethernet1/19"]
    assert member["rx_state"] == "Expired"
    assert "partner" not in member
    assert member["counters"]["lacpdus_sent"] == 100


def test_lldp_remote_ports(runtime: Muninn) -> None:
    """Retain two remote ports on the same chassis and local interface."""
    command = "show lldp neighbors all"
    output = _capture("paloalto_panos", command)
    first = output.split("Local information:", 2)[1]
    extra = first.replace("Port ID: ethernet1/12", "Port ID: ethernet1/11")
    result = runtime.parse(
        "paloalto_panos", command, output + "Local information:" + extra
    )
    neighbors = result["interfaces"]["ethernet1/11"]["neighbors"]
    assert set(neighbors["8c:36:7a:aa:bb:cc"]) == {"ethernet1/11", "ethernet1/12"}
    with pytest.raises(ParseError, match="Duplicate LLDP neighbor"):
        runtime.parse("paloalto_panos", command, output + "Local information:" + first)


def test_wrapped_filesystem(runtime: Muninn) -> None:
    """A wrapped source name and absent usage leave the mount intact."""
    cmd = "bash df -h"
    output = (
        _capture("arista_eos", cmd)
        .replace("/dev/sda1", "/dev/mapper/flash-volume\n          ")
        .replace("35%", "-")
    )
    row = runtime.parse("arista_eos", cmd, output)["/mnt/flash"]
    assert row["filesystem"] == "/dev/mapper/flash-volume"
    assert "use_pct" not in row
    with pytest.raises(ParseError, match="duplicate mount"):
        runtime.parse("arista_eos", cmd, output.replace("/mnt/flash", "/"))


def test_evpn_columns(runtime: Muninn) -> None:
    """Keep sparse peer counters in the right columns and VRFs."""
    cmd = "show bgp evpn summary"
    output = _capture("arista_eos", cmd)
    red = output.replace("default", "red").replace("8         8", "-         8", 1)
    red = red.replace("Estab  0      0", "Ready         7", 1)
    red = red.replace("8         8", "          9", 1)
    vrfs = runtime.parse("arista_eos", cmd, output + red)["vrfs"]
    peer = vrfs["red"]["neighbors"]["10.0.250.11"]
    assert "msg_rcvd" not in peer and "prefix_received" not in peer
    second = vrfs["red"]["neighbors"]["10.0.250.12"]
    assert "msg_rcvd" not in second and second["msg_sent"] == 9
    assert peer["state"] == "Ready" and peer["prefix_accepted"] == 7
    assert vrfs["default"]["neighbors"]["10.0.250.11"]["prefix_received"] == 0
    with pytest.raises(ParseError, match="Duplicate BGP VRF"):
        runtime.parse("arista_eos", cmd, output + output)


def test_absent_transceiver_name(runtime: Muninn) -> None:
    """A placeholder cannot identify an interface."""
    cmd = "show interfaces transceiver hardware"
    output = _capture("arista_eos", cmd).replace("Name: Et1", "Name: -")
    with pytest.raises(ParseError, match="Name: -"):
        runtime.parse("arista_eos", cmd, output)


def test_module_columns(runtime: Muninn) -> None:
    """Empty serial and hardware version must not shift adjacent fields."""
    cmd = "show module"
    output = _capture("arista_eos", cmd).replace("XX16380393", "")
    output = output.replace("14.20", "     ").replace("3     DCS", "-     DCS")
    output = output.replace("DCS-7500-SUP2  ", "DCS-7500-SUP2-EXTENDED ")
    module = runtime.parse("arista_eos", cmd, output)["modules"]["1"]
    assert module["model"] == "DCS-7500-SUP2-EXTENDED"
    assert module["software_version"] == "4.19.5M"
    assert not {"hardware_version", "serial_number", "ports"}.intersection(module)


def test_process_columns(runtime: Muninn) -> None:
    """Omit a missing percentage and reject trailing summary garbage."""
    cmd = "show processes top once"
    output = _capture("arista_eos", cmd).replace("0.0  0.3", "-    0.3", 1)
    row = runtime.parse("arista_eos", cmd, output)["processes"]["1"]
    assert row["mem_percent"] == 0.3 and "cpu_percent" not in row
    with pytest.raises(ParseError, match="bad-row"):
        runtime.parse("arista_eos", cmd, output.replace("zombie", "zombie bad-row"))


def test_sparse_vlans(runtime: Muninn) -> None:
    """A wide VLAN name or missing final field must not move the tag."""
    cmd = "show ethernet-switching interfaces"
    name = "engineering-network-300"
    output = _capture("juniper_junos", cmd).replace("vlan300", name)
    output = output.replace("untagged unblocked", "untagged", 1)
    output = output.replace(
        "down    default                            unblocked", "down"
    )
    ports = runtime.parse("juniper_junos", cmd, output)["interfaces"]
    assert ports["ae0.0"]["vlan_members"]["default"] == {"tagging": "untagged"}
    assert ports["ge-0/0/7.0"] == {"state": "down"}
    vlan = ports["ge-0/0/2.0"]["vlan_members"][name]
    assert vlan["tag"] == 300 and vlan["tagging"] == "untagged"


def test_mac_columns(runtime: Muninn) -> None:
    """Retain a router ID without a next hop, even with a blank age."""
    cmd = "show ethernet-switching table"
    output = _capture("juniper_junos", cmd).replace(
        "-   ae3.0                  0         0",
        "    ae3.0                            7",
    )
    vlans = runtime.parse("juniper_junos", cmd, output)["routing_instances"][
        "default-switch"
    ]["vlans"]
    assert vlans["Vlan2"]["bc:ac:0a:ca:ca:30"]["ae3.0"] == {"flags": "DR", "rtr_id": 7}


def test_sparse_interfaces(runtime: Muninn) -> None:
    """Keep a zone without forwarding, the last address, or aggregation."""
    cmd = "show interface all"
    output = _capture("paloalto_panos", cmd).replace("vr:vrf01", "        ", 1)
    output = output.replace("0      192.0.2.1/28", "-").replace(
        "00:1b:17:aa:bb:01", "", 1
    )
    output = (
        output[: output.index("aggregation groups")]
        + output[output.index("total configured logical") :]
    )
    result = runtime.parse("paloalto_panos", cmd, output)
    assert "aggregation_groups" not in result
    assert "mac_address" not in result["hardware_interfaces"]["ethernet1/8"]
    assert result["logical_interfaces"]["ethernet1/8"] == {
        "id": 23,
        "vsys": 3,
        "zone": "ZONE_TECH",
    }


def test_lacp_columns(runtime: Muninn) -> None:
    """Keep later state and counters when a partner has missing data."""
    cmd = "show lacp aggregate-ethernet all"
    output = _capture("paloalto_panos", cmd).replace("65534", "-", 1)
    output = output.replace("Tx_Rx", "     ", 1).replace(
        "3      1        Active", "-      1        Active"
    )
    output = output.replace("100      100", "-        100", 1)
    group = runtime.parse("paloalto_panos", cmd, output)["ae_groups"]["ae1"]
    assert "system_priority" not in group["partner"]
    member = group["members"]["ethernet1/19"]
    assert "mux_state" not in member and member["sel_state"] == "Selected"
    assert "number" not in member["partner"]
    assert "lacpdus_sent" not in member["counters"]
    assert member["counters"]["lacpdus_received"] == 100
    with pytest.raises(ParseError, match="bad-row"):
        runtime.parse(
            "paloalto_panos", cmd, output.replace("ethernet1/19", "bad-row", 1)
        )


def test_lldp_optional_fields(runtime: Muninn) -> None:
    """A missing neighbor section differs from an explicitly empty one."""
    cmd = "show lldp neighbors all"
    output = _capture("paloalto_panos", cmd).replace("TTL: 105", "TTL: -", 1)
    ports = runtime.parse("paloalto_panos", cmd, output)["interfaces"]
    peer = ports["ethernet1/11"]["neighbors"]["8c:36:7a:aa:bb:cc"]["ethernet1/12"]
    assert "ttl" not in peer
    local = output.split("Neighbor information:")[0]
    assert (
        "neighbors"
        not in runtime.parse("paloalto_panos", cmd, local)["interfaces"]["ethernet1/11"]
    )


def test_routing_placeholders(runtime: Muninn) -> None:
    """Separate an absent limit from a reported zero."""
    cmd = "show routing resource"
    output = _capture("paloalto_panos", cmd).replace("10000", "-", 1)
    output = output.replace("             5", "             N/A")
    routes = runtime.parse("paloalto_panos", cmd, output)["routes"]
    assert "limit" not in routes["All"] and "total" not in routes["Static"]
    assert routes["RIP"]["total"] == 0
