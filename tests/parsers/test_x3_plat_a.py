"""IOS-XE platform variations based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"
_INTERFACE = "show interface GigabitEthernet1/0/45 platform"
_TRAY = "show platform hardware chassis fantray detail"
_SUPPLY = "show platform hardware chassis power-supply detail switch active all"
_POOL = "show platform hardware cpp active feature nat datapath pool"
_MAP = "show platform hardware cpp active feature nat datapath map"


def _capture(command: str, case: str = "001") -> str:
    directory = _ROOT / command.replace(" ", "_").replace("/", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "case", "value"),
    [
        (_INTERFACE, "001", "355068592 Total bytes"),
        (_INTERFACE, "001", "SubIf count"),
        (_INTERFACE, "001", "media type is"),
        (_MAP, "001", "I/f Map Table End"),
        (_TRAY, "001", "3180"),
        (_TRAY + " all", "001", "4975"),
        (_SUPPLY, "001", "469.0000"),
        (_SUPPLY, "002", "239"),
        (_POOL, "001", "refcnt"),
        (
            "show platform dhcpsnooping client stats 44AE.25D3.6006",
            "001",
            "PUNT:RECEIVED",
        ),
    ],
)
def test_unreadable_row(command: str, case: str, value: str) -> None:
    """Errors include the unrecognized row even among other valid entries."""
    output = _capture(command, case)
    assert value in output
    with pytest.raises(ParseError, match="unreadable"):
        Muninn().parse("iosxe", command, output.replace(value, "unreadable", 1))


def test_down_interface() -> None:
    """A down port can have a multiword reason and no manager subblocks."""
    output = (
        _capture(_INTERFACE).split("Interface Manager status")[0].rsplit("\n", 1)[0]
    )
    output = output.replace(
        "is up, line protocol is up (connected)",
        "is administratively down, line protocol is down (link down)",
    )
    entry = Muninn().parse("iosxe", "show interface Gi1/0/45 platform", output)[
        "interfaces"
    ]["GigabitEthernet1/0/45"]
    assert entry["status"] == "administratively down"
    assert entry["line_protocol_reason"] == "link down"
    assert "manager" not in entry


@pytest.mark.parametrize("suffix", [" 1", " 1 switch active", " all switch standby"])
def test_tray_arguments(suffix: str) -> None:
    """Scope arguments select the parser without adding unprinted identifiers."""
    output = _capture(_TRAY + " all").split("FT2:")[0].replace("GREEN", "FAULT LATCHED")
    result = Muninn().parse("iosxe", _TRAY + suffix, output)
    assert result["fan_trays"]["FT1"]["status_led"] == "FAULT LATCHED"


def test_duplicate_mapping_by_vrf() -> None:
    """A mapping ID may recur in another VRF but cannot overwrite its own row."""
    command = _MAP
    output = _capture(command).replace("mapping id 2", "mapping id 1")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("iosxe", command, output)
    result = Muninn().parse("iosxe", command, output.replace("vrfid 0", "vrfid 9", 1))
    assert result["vrfs"]["9"]["mappings"]["1"]["refcount"] == 3
    assert result["vrfs"]["0"]["mappings"]["1"]["refcount"] == 5


def test_missing_current() -> None:
    """A bare N/A in an amperage field has no unit suffix."""
    output = _capture(_SUPPLY).replace("4.0000 A", "N/A")
    supplies = Muninn().parse("iosxe", _SUPPLY, output)["power_supplies"]
    assert "input_current_amps" not in supplies["PS1"]
    assert supplies["PS2"]["input_current_amps"] == 0


def test_interface_values_on_idle_port() -> None:
    """Preserve new states and omit only the unavailable readings."""
    output = (
        _capture(_INTERFACE)
        .replace("45 is up", "45\n is up")
        .replace("Full-duplex", "Negotiating")
        .replace("loopback not set", "loopback pending")
        .replace("set (10 sec)", "not set")
        .replace("1000000 Kbit", "-- Kbit")
        .replace("255/255", "-")
        .replace("3000 bits", "N/A bits")
        .replace("0/2000/0/0", "0/2000/-/0")
        .replace("0 CRC", "-- CRC")
        .replace("9088.5526.5bad", "9088.5526.5BAD")
    )
    entry = Muninn().parse("iosxe", _INTERFACE, output)["interfaces"][
        "GigabitEthernet1/0/45"
    ]
    assert entry["duplex"] == "Negotiating"
    assert entry["loopback_set"] == "pending"
    assert entry["address"] == "9088.5526.5BAD"
    assert entry["input_rate_pps"] == 3 and entry["delay_usec"] == 10
    assert (
        not {"keepalive_seconds", "input_rate_bps", "bandwidth_kbps", "reliability"}
        & entry.keys()
    )
    assert "drops" not in entry["input_queue"]
    assert "crc" not in entry["counters"]


def test_receive_only() -> None:
    """The right-hand counter stays in receive when transmit is blank."""
    output = _capture(_INTERFACE).replace("13794363 Total bytes", " " * 20)
    controller = Muninn().parse("iosxe", _INTERFACE, output)["interfaces"][
        "GigabitEthernet1/0/45"
    ]["controller"]
    assert "Total bytes" not in controller["transmit"]
    assert controller["receive"]["Total bytes"] == 355068592


def test_full_controller_columns() -> None:
    """A full-width receive count can start a single space after the label."""
    label = "8192 to 16383 byte frames"
    output = _capture(_INTERFACE).replace(
        f"\t            0 {label}", f"\t1234567890123 {label}"
    )
    controller = Muninn().parse("iosxe", _INTERFACE, output)["interfaces"][
        "GigabitEthernet1/0/45"
    ]["controller"]
    assert controller["transmit"][label] == 0
    assert controller["receive"][label] == 1234567890123


def test_sparse_authentication() -> None:
    """A wrapped port and blank cells leave the next columns in place."""
    command = "show platform authentication sbinfo interface Gi1/0/24"
    output = (
        _capture(command)
        .replace("Gi1/0/24  001", "GigabitEthernet1/0/24\n           001")
        .replace("VALID   VALID", "        VALID")
        .replace("0x94000008", " " * 10)
        .replace("1     0     0", "1           0")
        .replace("None", "")
    )
    result = Muninn().parse("iosxe", command, output)
    assert "status" not in result["domains"]["DATA"]
    assert result["domains"]["VOICE"]["status"] == "VALID"
    port = result["interfaces"]["GigabitEthernet1/0/24"]
    assert port["clients"]["001b.0c18.918d"]["VOICE"] == {
        "vlan": 100,
        "port_open": "0x0002",
    }
    vlan = port["vlans"]["1"]["DATA"]
    assert "fwd_count" not in vlan and vlan["client_count"] == 0


def test_debug_columns() -> None:
    """Full feature names and missing verbosity respect column boundaries."""
    command = "show platform conditions"
    output = _capture(command).replace("NOT REGISTER  ", "LongFeature12 ")
    wrapped = output.replace("LongFeature12 ", "LongFeature12\n" + " " * 14)
    assert Muninn().parse("iosxe", command, wrapped) == Muninn().parse(
        "iosxe", command, output
    )
    for level in ("verbose", ""):
        result = Muninn().parse("iosxe", command, output.replace("verbose", level))
        setting = result["features"]["LongFeature12"]["dataplane"]["NOT REGISTERED"]
        assert setting.get("level") == (level or None)


@pytest.mark.parametrize(
    ("command", "case", "cell"),
    [
        ("show platform dhcpsnooping client stats 44AE.25D3.6006", "001", "100"),
        (
            "show platform hardware chassis rp active fan-speed-control-data",
            "001",
            "76",
        ),
        (_TRAY, "001", "3240"),
        (_TRAY + " all", "001", "4975"),
        (_SUPPLY, "002", "1.6"),
    ],
)
def test_blank_cell(command: str, case: str, cell: str) -> None:
    """Blank readings have the same meaning as an explicit dash."""
    output = _capture(command, case)
    assert cell in output
    parser = Muninn()
    assert parser.parse(
        "iosxe", command, output.replace(cell, " " * len(cell), 1)
    ) == parser.parse("iosxe", command, output.replace(cell, "-", 1))


def test_missing_rpm() -> None:
    """Keep the outlet speed when no inlet measurement is available."""
    command = _TRAY + " switch active"
    output = _capture(command).replace("8330 RPM", "N/A")
    assert Muninn().parse("iosxe", command, output)["fan_trays"]["FT1"] == {
        "outlet_rpm": 10015,
        "pwm_percent": 30,
    }


def test_optional_power_sections() -> None:
    """Measurements stand alone and individual register fields may be absent."""
    registers, readings = _capture(_SUPPLY, "002").split(" Power ", 1)
    parser = Muninn()
    supply = parser.parse("iosxe", _SUPPLY, " Power " + readings)["power_supplies"][
        "PS2"
    ]
    assert supply["input_a_voltage_volts"] == 239 and "registers" not in supply
    registers = registers.replace("0x00 0x00 0x00  No Faults", "-  No Faults")
    supply = parser.parse("iosxe", _SUPPLY, registers)["power_supplies"]["PS2"]
    assert supply["registers"]["REAL_TIME_FAULT"] == {"description": "No Faults"}


def test_nat_continuations() -> None:
    """Wrap a mapping at a label and a pool inside a name."""
    parser = Muninn()
    command = _MAP
    output = _capture(command)
    assert parser.parse(
        "iosxe", command, output.replace(" Global IP", "\n Global IP")
    ) == parser.parse("iosxe", command, output)
    output = (
        _capture(_POOL)
        .replace("120-pool", "long-pool-\nname")
        .replace("next 0x0 prev", "next -- prev")
        .replace("vrfid 0 next 0x0", "vrfid 0 next N/A")
    )
    pool = parser.parse("iosxe", _POOL, output)["vrfs"]["0x0"]["pools"]["6"]
    assert pool["pool_name"] == "long-pool-name"
    assert "next" not in pool["conf_blocks"]["120.100.1.1"]
    assert "next" not in pool["allocated_addresses"]["0"]["120.100.1.1"]["0.0.0.0"]


def test_missing_bind_statistics() -> None:
    """No numeric data remains if all three metrics are unavailable."""
    command = "show platform hardware cpp active feature nat datapath bind"
    with pytest.raises(ParseError, match="Missing bind statistics"):
        Muninn().parse("iosxe", command, _capture(command).replace("0", "-"))
