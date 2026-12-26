"""Exercise IOS-XE platform command variants and damaged rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    path = Path(__file__).parent / "iosxe" / f"show_platform_{case}" / "input.txt"
    return path.read_text()


@pytest.mark.parametrize(
    ("case", "number"),
    [
        ("hardware_voltage_margin_switch_1_rp_active/001_rails", 5),
        ("integrity/001_unsigned", 9),
        ("mrp_mappings/001_rings", 6),
        ("nat_translations_standby_statistics/001_static", 4),
        ("pm_etherchannel_10_group-mask/001_members", 8),
        ("oir_states/002_frus", 10),
        ("packet-trace_packet_3/001_vtcp", 14),
        ("pm_interface-numbers/001_ports", 3),
        ("power/001_chassis", 6),
        ("software_access-list_F0_summary/001_acls", 3),
        ("software_access-list_fp_active_statistics/001_messages", 5),
    ],
)
def test_bad_row(runtime: Muninn, case: str, number: int) -> None:
    """Unreadable and duplicate rows must identify the offending line."""
    command = "show platform " + case.split("/")[0].replace("_", " ")
    rows = _capture(case).splitlines()
    for extra in ("unreadable row", rows[number - 1]):
        output = "\n".join([*rows[:number], extra, *rows[number:]])
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output)
        assert extra.strip() in str(exc.value)


def test_slot_down(runtime: Muninn) -> None:
    """Preserve a new state and omit a missing allocation."""
    output = _capture("power/001_chassis").replace(
        "ok, active            105", "down  -"
    )
    result = runtime.parse("iosxe", "show platform power", output)
    assert result["slots"]["R0"] == {"type": "ASR1000-RP2", "state": "down"}


def test_host_vlans(runtime: Muninn) -> None:
    """A host can have an access policy on more than one VLAN."""
    rows = _capture("host-access-table_Gi1_0_24/001_dot1x").splitlines()
    rows.insert(-1, rows[-2].replace("100", "200").replace("permit", "deny"))
    command = "show platform host-access-table GigabitEthernet 1/0/24"
    result = runtime.parse("iosxe", command, "\n".join(rows))
    policies = result["sources"]["001b.0c18.918d"]
    assert policies["100"]["access_mode"] == "permit"
    assert policies["200"]["access_mode"] == "deny"


def test_integrity_nonce(runtime: Muninn) -> None:
    """Route the nonce form to the signed parser using the existing capture."""
    output = _capture("integrity_sign/001_basic")
    command = "show platform integrity sign"
    signed = runtime.parse("iosxe", command, output)
    assert runtime.parse("iosxe", command + " nonce 2365", output) == signed


def test_switch_summary(runtime: Muninn) -> None:
    """The switch selector leaves the access list columns unchanged."""
    output = _capture("software_access-list_F0_summary/001_acls")
    command = "show platform software access-list"
    plain = runtime.parse("iosxe", command + " F0 summary", output)
    assert (
        runtime.parse("iosxe", command + " switch active F0 summary", output) == plain
    )


@pytest.mark.parametrize(
    ("case", "extra"),
    [
        ("integrity_sign/001_basic", "Boot measurements follow"),
        ("nat_translations_active/001_basic", "Extended translation details"),
    ],
)
def test_released_output(runtime: Muninn, case: str, extra: str) -> None:
    """Keep accepting unrecognized lines in the two released parsers."""
    command = "show platform " + case.split("/")[0].replace("_", " ")
    output = _capture(case)
    expected = runtime.parse("iosxe", command, output)
    assert runtime.parse("iosxe", command, output + "\n" + extra) == expected


def test_integrity_fields(runtime: Muninn) -> None:
    """An unreported measurement and an unsupported command are distinct."""
    rows = _capture("integrity/001_unsigned").splitlines()
    rows[3] = "Boot 0 Hash: N/A"
    rows[8] = rows[8].split(":")[0] + ": -"
    command = "show platform integrity"
    result = runtime.parse("iosxe", command, "\n".join(rows))
    assert "hash" not in result["boot"]["slots"]["0"]
    assert rows[8].split(":")[0] not in result["os_hashes"]
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " bogus", _capture("integrity_sign/001_basic"))


def test_sparse_voltage(runtime: Muninn) -> None:
    """A blank voltage must leave the nominal reading in place."""
    output = _capture("hardware_voltage_margin_switch_1_rp_active/001_rails")
    output = output.replace("1315.69", "       ").replace("3.00       0", "3.00", 1)
    command = "show platform hardware voltage margin switch 1 rp active"
    output = output.replace("P3V3_PCH", "P3V3_LONG_RAIL_NAME" + "\n")
    channels = runtime.parse("iosxe", command, output)["channels"]
    assert channels["1"]["voltage_mv"] == 3321.94
    channel = channels["0"]
    assert "voltage_mv" not in channel and "monitor" not in channel
    assert channel["nominal_voltage_mv"] == 1300


def test_sparse_host(runtime: Muninn) -> None:
    """A missing feature must leave the host type in place."""
    output = _capture("host-access-table_Gi1_0_24/001_dot1x")
    output = output.replace("dot1x        dynamic", "             dynamic")
    result = runtime.parse("iosxe", "show platform host-access-table Gi1/0/24", output)
    host = result["sources"]["001b.0c18.918d"]["100"]
    assert host == {"access_mode": "permit", "type": "dynamic"}


def test_unmapped_ring(runtime: Muninn) -> None:
    """Keep the printed ring ID even when the instance is unavailable."""
    output = _capture("mrp_mappings/001_rings").rstrip()[:-1] + "-"
    assert (
        runtime.parse("iosxe", "show platform mrp mappings", output)["rings"]["22"]
        == {}
    )


def test_partial_nat_statistics(runtime: Muninn) -> None:
    """Omit unavailable Netflow and TCAM data independently."""
    output = _capture("nat_translations_active_statistics/001_mixed")
    output = output.replace("Netflow Type            : NA\n", "").replace(
        "60 of", "- of"
    )
    command = "show platform nat translations active statistics"
    stats = runtime.parse("iosxe", command, output)
    assert "netflow_type" not in stats
    assert stats["tcam"] == {"total": 3072, "utilization_percent": 1.95}


def test_sparse_oir(runtime: Muninn) -> None:
    """Preserve multiword states when provisioning and port counts are missing."""
    output = (
        _capture("oir_states/002_frus")
        .replace("Yes             ADDED", "                idle now")
        .replace("8               ADDED", "-               down")
    )
    result = runtime.parse("iosxe", "show platform oir states", output)
    assert result["cards"]["5"] == {"type": "8208", "state": "idle now"}
    assert result["frus"]["5"] == {"fru_type": "4", "state": "down"}


def test_partial_packets(runtime: Muninn) -> None:
    """A short summary must not consume the next packet or its TCP event."""
    output = _capture("packet-trace_packet_all/001_paths")
    output = (
        output.split("  Output")[0]
        + "  State : IDLE\nPacket: 1 "
        + output.split("Packet: 1 ", 1)[1]
    )
    output = output.replace("WIN 63840", "WIN -", 1)
    packets = runtime.parse("iosxe", "show platform packet-trace packet all", output)[
        "packets"
    ]
    assert packets["0"] == {"cbug_id": 104, "input": "INJ.2", "state": "IDLE"}
    assert "win" not in packets["1"]["iosd_path_flow"][-1]["tcp"]


def test_numeric_name(runtime: Muninn) -> None:
    """Preserve leading zeros in feature names."""
    output = _capture("packet-trace_packet_2/001_egress").replace("cmap", "0012")
    result = runtime.parse("iosxe", "show platform packet-trace packet 2", output)
    assert result["packets"]["2"]["path_trace"][1]["fields"]["Class-map name"] == "0012"


def test_sparse_members(runtime: Muninn) -> None:
    """Handle a wrapped member name and unavailable IDs independently."""
    output = _capture("pm_etherchannel_10_group-mask/001_members")
    output = output.replace("0x16                    0", "\n  0x16").replace(
        "0x17", "    "
    )
    command = "show platform pm etherchannel 10 group-mask"
    members = runtime.parse("iosxe", command, output)["interfaces"]
    assert members["TenGigabitEthernet2/0/13"] == {"if_id": "0x16"}
    assert members["TenGigabitEthernet2/0/14"] == {"ec_index": 1}


def test_sparse_interfaces(runtime: Muninn) -> None:
    """Track status and index columns across variable-width identifiers."""
    output = _capture("pm_interface-numbers/001_ports")
    output = output.replace("0x20001B   0x6        4", "           idle", 1)
    output = output.replace("Twe1/0/2 ", "TwentyFiveGigE1/0/2\n  ", 1).replace(
        "10  2 ", "--  2 ", 1
    )
    output = output.replace("Twe1/0/3      ", "TwentyFiveGigE1/0/3 ").replace(
        "0x0        6\n", "0x0\n", 1
    )
    ports = runtime.parse("iosxe", "show platform pm interface-numbers", output)[
        "interfaces"
    ]
    port = ports["TwentyFiveGigE1/0/1"]
    assert (
        port["state"] == "idle"
        and "snmp_if_index" not in port
        and "status2" not in port
    )
    assert "snmp_if_index" not in ports["TwentyFiveGigE1/0/3"]
    assert "iif_id" not in ports["TwentyFiveGigE1/0/2"]


def test_sparse_supplies(runtime: Muninn) -> None:
    """A load without a capacity stays in the load column."""
    output = _capture("power/001_chassis").replace("696 W", "N/A W")
    output = output.replace("1100         132", "             132").replace(
        "1100         204", "1100"
    )
    result = runtime.parse("iosxe", "show platform power", output)
    assert "total_load_w" not in result
    supplies = result["power_supplies"]
    assert supplies["P0"]["load_w"] == 132 and "capacity_w" not in supplies["P0"]
    assert supplies["P1"]["capacity_w"] == 1100 and "load_w" not in supplies["P1"]


def test_wrapped_acl(runtime: Muninn) -> None:
    """Retain long names and sparse reference counts."""
    output = _capture("software_access-list_F0_summary/001_acls")
    name = "redirect_" * 6
    output = output.replace("IP-Adm-V4-Int-ACL-global", name + "\n")
    output = output.replace("preauth_v4".ljust(37), "Z" * 37)
    output = output.replace(
        "3            0            2", "3                         2"
    )
    result = runtime.parse(
        "iosxe", "show platform software access-list F0 summary", output
    )
    assert result["access_lists"]["Z" * 37]["index"] == 4
    assert result["access_lists"][name]["index"] == 2
    assert result["access_lists"]["IP-Adm-V6-Int-ACL-global"] == {
        "index": 3,
        "downloaded_aces": 2,
    }


def test_partial_acl_counters(runtime: Muninn) -> None:
    """A placeholder does not suppress other counters on the same line."""
    output = _capture("software_access-list_fp_active_statistics/001_messages")
    output = output.replace("Entry Add: 1", "Entry Add: -").replace(
        "ACK Error: 0", "ACK Error: N/A", 1
    )
    command = "show platform software access-list fp active statistics"
    stats = runtime.parse("iosxe", command, command + "\n" + output)
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("iosxe", command, output.replace("IPv4", "garbage row\nIPv4", 1))
    assert "entry_add" not in stats["address_families"]["IPv4"]
    assert stats["address_families"]["IPv4"]["entry_delete"] == 0
    assert stats["qfp"]["Match Add"] == {"count": 0, "replace": 0, "ack_success": 0}


def test_port_data_width(runtime: Muninn) -> None:
    """An overflowing setting must stay together and blank settings are omitted."""
    output = _capture("pm_port-data_Gi1_0_24/001_access")
    value = "manual-inactive-security-policy"
    output = output.replace("Multi-Static         Multi-Static", value + "  idle")
    output = output.replace("32767", "     ")
    result = runtime.parse("iosxe", "show platform pm port-data Gi1/0/24", output)
    assert result["fields"]["Access Mode"] == {"admin": value, "oper": "idle"}
    assert "ExAccess Vlan Id" not in result["fields"]
