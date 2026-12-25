"""Checks derived from IOS-XE interface and hardware captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        ("show controllers", "show_controllers/001_registers", "CTRL:00000000"),
        ("show idb", "show_idb/001_subblocks", "Ether(1)"),
        ("show idprom all", "show_idprom_all/001_stack", "Controller Type"),
        ("show loopdetect", "show_loopdetect/001_ports", "Gi1/1"),
        (
            "show idprom all eeprom",
            "show_idprom_all_eeprom/001_chassis",
            "PCB Serial Number",
        ),
        ("show idprom all", "show_idprom_all/003_midplane", "28 AC 9E 1A 4F AC"),
        (
            "show idprom interface Te1/1/1",
            "show_idprom_interface_Te1_1_1/001_seeprom",
            "0x20:",
        ),
        (
            "show interfaces transceiver supported-list",
            "show_interfaces_transceiver_supported-list/002_basic",
            "GLC-FE-100FX-RGD",
        ),
        (
            "show cable-diagnostics tdr interface Gi1/0/18",
            "show_cable-diagnostics_tdr_interface_Gi1_0_18/001_lengths",
            "Pair B",
        ),
        (
            "show pm port interface Gi1/0/24",
            "show_pm_port_interface_Gi1_0_24/001_access",
            "linkflapcnt",
        ),
        (
            "show hw-module subslot 0/1 entity",
            "show_hw-module_subslot_0_1_entity/001_sensors",
            "1599",
        ),
    ],
)
def test_invalid_row(command: str, case: str, value: str) -> None:
    """A bad row in otherwise valid output identifies the offending text."""
    output = _capture(case).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn().parse("iosxe", command, output)


def test_duplicate_pair() -> None:
    """A second entry for a local pair must not overwrite its measurement."""
    output = _capture("show_cable-diagnostics_tdr_interface_Gi2_7/001_pins")
    with pytest.raises(ParseError, match="1-2"):
        Muninn().parse(
            "iosxe",
            "show cable-diagnostics tdr interface Gi2/7",
            output.replace("3-6", "1-2"),
        )


def test_down_transceiver() -> None:
    """Both command spellings support a state without optical readings."""
    output = _capture("show_hw_module_subslot_0_1_transceiver_0_status/001_optical")
    header = output.strip().splitlines()[0].replace("enabled", "powered down")
    result = Muninn().parse(
        "iosxe", "show hw-module subslot 0/1 transceiver 0 status", header
    )
    assert result == {
        "slot": "0",
        "subslot": "1",
        "port": "0",
        "status": "powered down",
    }


def test_stack_fan_tray() -> None:
    """The command's switch and tray arguments are absent from the EEPROM."""
    output = _capture("show_idprom_fan-tray_1_eeprom_detail/001_fan")
    result = Muninn().parse(
        "iosxe",
        "show idprom switch 1 fan-tray 1 eeprom detail",
        output.replace("FOX2816P950", "--"),
    )
    assert result["board_revision"] == "02"
    assert "pcb_serial_number" not in result
    assert "chassis_serial_number" not in result


@pytest.mark.parametrize(
    ("command", "case"),
    [
        (
            "show interfaces counters",
            "show_interfaces_Port-channel10_counter_etherchannel/001_members",
        ),
        ("show interfaces summary vlan", "show_interface_summary_vlan/001_ranges"),
    ],
)
def test_released_parsers_ignore_extra_lines(command: str, case: str) -> None:
    """Retain the original tolerance for framing and unrecognized footers."""
    output = _capture(case)
    parser = Muninn()
    assert parser.parse(
        "iosxe", command, "banner\n" + output + "\nfooter"
    ) == parser.parse("iosxe", command, output)


def test_down_eee_port() -> None:
    """Keep a down port with an unfamiliar EEE state and no counters."""
    output = _capture("show_eee_status_interface_Te1_0_47/001_interface")
    short = output.partition("Rx LPI")[0].replace("is up", "is down")
    result = Muninn().parse(
        "iosxe",
        "show eee status interface Te1/0/47",
        short.replace("Operational", "Waiting for peer"),
    )
    assert result["interfaces"]["TenGigabitEthernet1/0/47"] == {
        "status": "down",
        "eee": "Waiting for peer",
    }


@pytest.mark.parametrize(
    "case",
    [
        "show_idprom_interface_Gi1_0_2/001_sfp",
        "show_cable-diagnostics_tdr_interface_Gi2_7/001_pins",
        "show_controllers/001_registers",
        "show_eee_status_interface_Gi1_0_27/001_asic",
        "show_eee_capabilities_interface_Te1_0_47/001_partner",
        "show_hw_module_subslot_0_1_transceiver_0_status/001_optical",
        "show_hw-module_subslot_0_1_entity/001_sensors",
        "show_hw-module_subslot_1_0_attribute/001_extended",
        "show_pm_vp_interface_Gi3_0_3_1001/001_forwarding",
        "show_pm_port_interface_Gi1_0_24/001_access",
        "show_interfaces_transceiver_supported-list/002_basic",
    ],
)
def test_cli_framing(case: str) -> None:
    """Prompts, command echoes, and CRLF must not alter parsed data."""
    folder = Path(case).parent
    path = Path(__file__).parent / "iosxe" / folder / "command.txt"
    command = (
        path.read_text().strip() if path.exists() else folder.name.replace("_", " ")
    )
    output = _capture(case)
    wrapped = f"SW1#{command}\n{output}\nSW1#".replace("\n", "\r\n")
    parser = Muninn()
    assert parser.parse("iosxe", command, wrapped) == parser.parse(
        "iosxe", command, output
    )


def test_sparse_tdr() -> None:
    """Blank speed, length, remote pair, or status must not shift adjacent fields."""
    output = _capture("show_cable-diagnostics_tdr_interface_Gi1_0_18/001_lengths")
    output = (
        output.replace("Gi1/0/18    auto", "GigabitEthernet1/0/18\n        ")
        .replace("5    +/-", "--   +/-", 1)
        .replace("Pair A      Normal", "            Unknown failure")
        .replace("Pair B      Normal", "Pair B")
    )
    cable = Muninn().parse(
        "iosxe", "show cable-diagnostics tdr interface Gi1/0/18", output
    )["interfaces"]["GigabitEthernet1/0/18"]
    assert "speed" not in cable
    assert cable["pairs"]["Pair A"] == {"tolerance_m": 5, "status": "Unknown failure"}
    assert "status" not in cable["pairs"]["Pair B"]


def test_eee_placeholders() -> None:
    """N/A includes a slash that is part of the value."""
    output = _capture("show_eee_capabilities_interface_Te1_0_47/001_partner")
    entry = Muninn().parse(
        "iosxe",
        "show eee capabilities interface Te1/0/47",
        output.replace("EEE Incapable/None", "N/A/Waiting"),
    )["interfaces"]["TenGigabitEthernet1/0/47"]
    assert entry["interface"] == "Waiting"
    assert "asic" not in entry


def test_controller_down() -> None:
    """An absent driver configuration must not borrow the next port's data."""
    output = _capture("show_controllers/001_registers").replace(
        "Up MTU 1976 Speed 1000mbps Duplex full", "Down MTU 1976 Speed -- Duplex --"
    )
    output = output.replace("7628882", "").replace("1000mbps", "auto", 1)
    ports = Muninn().parse(
        "iosxe", "show controllers", output[output.index("GigabitEthernet") :]
    )["interfaces"]
    assert "configuration" not in ports["GigabitEthernet0/0/0"]
    assert (
        "input_packet_count"
        not in ports["GigabitEthernet0/0/0"]["cumulative_statistics"]
    )
    assert ports["GigabitEthernet0/0/1"]["configuration"]["speed"] == "auto"
    config = ports["GigabitEthernet0/0/2"]["configuration"]
    assert config["admin_state"] == "Down"
    assert "speed_mbps" not in config and "duplex" not in config


def test_empty_port_columns() -> None:
    """A missing final value leaves the interface in its own group."""
    parser = Muninn()
    output = (
        _capture("show_hw-module_slot_2_port-group_mode/001_inactive")
        .replace("inactive", "", 1)
        .replace("Hu2/0/26", "HundredGigabitEthernet2/0/26\n                         ")
    )
    ports = parser.parse("iosxe", "show hw-module slot 2 port-group mode", output)[
        "slots"
    ]["2"]["1"]
    assert ports["HundredGigabitEthernet2/0/25"] == {}
    assert ports["HundredGigabitEthernet2/0/26"] == {"mode": "inactive"}
    output = (
        _capture("show_fcs-threshold/001_ports")
        .replace("Te1/1           8", "Te1/1")
        .replace("Te1/2", "TenGigabitEthernet1/2\n")
    )
    ports = parser.parse("iosxe", "show fcs-threshold", output)["interfaces"]
    assert ports["TenGigabitEthernet1/1"] == {}
    assert ports["TenGigabitEthernet1/2"] == {"fcs_threshold": 8}


def test_oir_blank_model() -> None:
    """Keep a multiword status in the operational column."""
    output = (
        _capture("show_hw-module_subslot_0_0_oir/001_modules")
        .replace("ISR4451-X-4x1GE", " " * 15)
        .replace("ok", "powered down", 1)
        .replace("ok", "", 1)
        .replace("NIM-8MFT-T1/E1       ok", "NIM-8MFT-T1/E1\n" + " " * 45 + "idle", 1)
    )
    modules = Muninn().parse("iosxe", "show hw-module subslot 0/0 oir", output)[
        "subslots"
    ]
    assert modules["0/2"]["operational_status"] == "idle"
    assert modules["0/0"] == {"operational_status": "powered down"}
    assert modules["0/1"] == {"model": "NIM-2MFT-T1/E1"}


def test_partial_entity() -> None:
    """Preserve remaining entity indices when a transceiver is missing."""
    output = (
        _capture("show_hw-module_subslot_0_1_entity/001_sensors")
        .replace("1572", "--")
        .replace("1599", "N/A")
        .replace("port index:             1573", "")
        .replace("(2) ok", "(6) missing", 1)
    )
    ports = Muninn().parse("iosxe", "show hw-module subslot 0/1 entity", output)[
        "transceivers"
    ]
    assert "0" not in ports["2"]["non_zero_xcvr_sensors"]
    entry = ports["0"]
    assert "module_entity_index" not in entry and "port_index" not in entry
    assert entry["operational_status"] == {"code": 6, "status": "missing"}


def test_partial_attributes() -> None:
    """Optional power and OID values can be unavailable independently."""
    output = (
        _capture("show_hw-module_subslot_1_0_attribute/001_extended")
        .replace("[75]", "[--]")
        .partition("Port OID:")[0]
    )
    result = Muninn().parse("iosxe", "show hw-module subslot 1/0 attribute", output)
    assert "power_rating" not in result["basic_attributes"]
    assert "port_oid" not in result["extended_attributes"]


def test_sparse_idb() -> None:
    """Omit absent fields without losing the other state codes."""
    output = (
        _capture("show_idb/001_subblocks")
        .replace("1116", "--", 1)
        .replace("131072", "--")
        .replace("5000 ", "N/A ", 1)
        .replace("GigabitEthernet0/0 (", "GigabitEthernet0/0\n   (", 1)
        .replace("U,U,R", "U,-,Y", 1)
        .replace("(PF_IDB(3), Ether(1))", "", 1)
    )
    result = Muninn().parse("iosxe", "show idb", output)
    assert "maximum" not in result["software_idbs"]
    assert "size_each_bytes" not in result["summary"]["HWIDBs"]
    row = result["interfaces"]["Vlan1"]["H"]
    assert row == {"sort_index": 1, "current_state": "U", "shadow_state": "Y"}


def test_optical_lanes() -> None:
    """Keep lane identifiers and both power units from the optical report."""
    output = _capture("show_hw_module_subslot_0_1_transceiver_0_status/001_optical")
    output = output.replace("3252.5 mVolts", "003.2309 Volts").replace(
        "-2.7 dBm", "5.9 dBm (003.8899 mW)"
    )
    output += "\n  Rx power Network Lane[00] = -0.5 dBm ( 000.8964 mW)"
    output += "\n  Bias Current Network Lane[00] = 007.0494 mA"
    result = Muninn().parse(
        "iosxe", "show hw-module subslot 0/1 transceiver 0 status", output
    )
    assert result["tx_supply_voltage_volts"] == 3.2309
    assert result["tx_power_mw"] == 3.8899
    assert result["lanes"] == {
        "00": {"rx_power_dbm": -0.5, "rx_power_mw": 0.8964, "bias_current_ma": 7.0494}
    }


def test_missing_dom_version() -> None:
    """Blank versions remain distinct from a reported NONE."""
    output = _capture("show_interfaces_transceiver_supported-list/002_basic")
    output = (
        output.replace("ALL", "--", 1)
        .replace("GLC-FE-100LX-RGD         ALL", "GLC-FE-100LX-RGD")
        .replace("GLC-FE-100FX             ALL", "GLC-FE-100FX ALL")
    )
    entries = Muninn().parse(
        "iosxe", "show interfaces transceiver supported-list", output
    )["transceivers"]
    assert entries["GLC-FE-100FX-RGD"] == entries["GLC-FE-100LX-RGD"] == {}
    assert entries["GLC-FE-100FX"] == {"minimum_version": "ALL"}


def test_loopdetect_blank_timer() -> None:
    """A blank interval must not shift the elapsed time."""
    output = (
        _capture("show_loopdetect/001_ports")
        .replace("5        3", "         3")
        .replace("ERRDISABLE", "", 1)
    )
    port = Muninn().parse("iosxe", "show loopdetect", output)["interfaces"][
        "GigabitEthernet1/1"
    ]
    assert port == {"elapsed_time": 3, "port_to_errdisable": "errdisable Dest Port"}


@pytest.mark.parametrize(
    ("command", "case", "old", "new", "key"),
    [
        (
            "show idprom interface Gi1/0/2",
            "show_idprom_interface_Gi1_0_2/001_sfp",
            "1300",
            "--",
            "nominal_bitrate_mbps",
        ),
        (
            "show idprom tan switch 1",
            "show_idprom_tan_switch_1/001_revision",
            "G0",
            "",
            "switches.01.top_assembly_revision",
        ),
        (
            "show idprom all",
            "show_idprom_all/002_standalone",
            "1183",
            "--",
            "modules.1.max_power_requirement_watts",
        ),
        (
            "show pm vp interface Gi3/0/3 1001",
            "show_pm_vp_interface_Gi3_0_3_1001/001_forwarding",
            "es: 0",
            "es: --",
            "es",
        ),
        (
            "show eee status interface Te1/0/47",
            "show_eee_status_interface_Te1_0_47/001_interface",
            "is up",
            "is --",
            "interfaces.TenGigabitEthernet1/0/47.status",
        ),
    ],
)
def test_omitted_values(command: str, case: str, old: str, new: str, key: str) -> None:
    """Keep the other fields when a reported value becomes unavailable."""
    output = _capture(case).replace(old, new)
    result = Muninn().parse("iosxe", command, output)
    *path, field = key.split(".")
    for component in path:
        result = result[component]
    assert field not in result


def test_pm_protocols() -> None:
    """An unreported state still reserves the protocol name."""
    output = _capture("show_pm_port_interface_Gi1_0_24/001_access").replace(
        "ip=on", "ip=--", 1
    )
    command = "show pm port interface Gi1/0/24"
    assert "ip" not in Muninn().parse("iosxe", command, output)["protocols"]
    with pytest.raises(ParseError, match="ip=-- ip=on"):
        Muninn().parse("iosxe", command, output.replace("ip=--", "ip=-- ip=on"))


def test_sfp_media() -> None:
    """An unknown media field can also carry a value."""
    output = _capture("show_idprom_interface_Te1_1_1/001_seeprom").replace(
        "Media                :   Unknown", "Media: fiber"
    )
    assert (
        Muninn().parse("iosxe", "show idprom interface Te1/1/1", output)["media"]
        == "fiber"
    )


def test_loopdetect_invalid_padding() -> None:
    """A short invalid value cannot hide in the interface column."""
    output = _capture("show_loopdetect/001_ports").replace("Gi1/1   ", "Gi1/1 x ")
    with pytest.raises(ParseError, match="Gi1/1 x"):
        Muninn().parse("iosxe", "show loopdetect", output)


def test_wrapped_pm_history() -> None:
    """Wrapping a history between events keeps repeated transitions in order."""
    command = "show pm vp interface Gi3/0/3 1001"
    output = _capture("show_pm_vp_interface_Gi3_0_3_1001/001_forwarding")
    wrapped = output.replace(" (authen_enable)", "\n  (authen_enable)")
    parser = Muninn()
    assert parser.parse("iosxe", command, wrapped) == parser.parse(
        "iosxe", command, output
    )
