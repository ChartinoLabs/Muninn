"""Read component IDPROM records and detailed EEPROM data on IOS-XE."""

import re
from typing import Annotated, TypedDict, cast

from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._switching import reported
from muninn.schema import ModuleNumber, SchemaDoc


class Idprom(TypedDict, total=False):
    """Component identity, test data, and power specifications."""

    eeprom_version: int
    compatible_type: str
    controller_type: int
    hardware_revision: str
    top_assembly_part_number: str
    top_assembly_revision: str
    pcb_part_number: str
    board_revision: str
    deviation_numbers: list[str]
    fab_version: str
    fab_part_number: str
    pcb_serial_number: str
    chassis_serial_number: str
    rma_test_history: str
    rma_number: str
    rma_history: str
    eci_number: str
    power_supply_type: str
    max_power_output_at_220v_watts: int
    max_power_output_at_110v_watts: int
    clei_code: str
    product_identifier: str
    version_identifier: str
    manufacturing_test_data: str
    field_diagnostics_data: str
    base_mac_address: str
    chassis_mac_address: str
    mac_address_block_size: int
    environment_monitor_data: list[str]
    max_power_requirement_watts: int
    typical_power_requirement_watts: int
    max_power_output_watts: int
    platform_features: str


_LABELS = {
    "EEPROM version": "eeprom_version",
    "Compatible Type": "compatible_type",
    "Controller Type": "controller_type",
    "Hardware Revision": "hardware_revision",
    "Top Assy. Part Number": "top_assembly_part_number",
    "Top Assy. Revision": "top_assembly_revision",
    "PCB Part Number": "pcb_part_number",
    "Board Revision": "board_revision",
    "Deviation Number": "deviation_numbers",
    "Fab Version": "fab_version",
    "Fab Part Number": "fab_part_number",
    "PCB Serial Number": "pcb_serial_number",
    "Chassis Serial Number": "chassis_serial_number",
    "RMA Test History": "rma_test_history",
    "RMA Number": "rma_number",
    "RMA History": "rma_history",
    "ECI Number": "eci_number",
    "Power Supply Type": "power_supply_type",
    "Max Power Output at 220V": "max_power_output_at_220v_watts",
    "Max Power Output at 110V": "max_power_output_at_110v_watts",
    "CLEI Code": "clei_code",
    "Product Identifier (PID)": "product_identifier",
    "Version Identifier (VID)": "version_identifier",
    "Manufacturing Test Data": "manufacturing_test_data",
    "Field Diagnostics Data": "field_diagnostics_data",
    "Base MAC Address": "base_mac_address",
    "Chassis MAC Address": "chassis_mac_address",
    "MAC Address block size": "mac_address_block_size",
    "Environment Monitor Data": "environment_monitor_data",
    "Max Power Requirement": "max_power_requirement_watts",
    "Typical Power Requirement": "typical_power_requirement_watts",
    "Max Power Output": "max_power_output_watts",
    "Platform features": "platform_features",
}


def _records(lines: list[str]) -> list[tuple[str, str, str]]:
    records: list[tuple[str, str, str]] = []
    for line in lines:
        label, sep, value = line.partition(":")
        if sep and label.strip() in _LABELS:
            records.append((_LABELS[label.strip()], value.strip(), line))
        elif (
            records
            and records[-1][0] in {"environment_monitor_data", "platform_features"}
            and re.fullmatch(r"[\dA-Fa-f]{2}(?:\s+[\dA-Fa-f]{2})*", line)
        ):
            key, previous, first = records[-1]
            records[-1] = (key, f"{previous} {line}", first)
        else:
            raise ValueError(f"Invalid IDPROM field: {line}")
    return records


def _scalar(key: str, value: str, line: str) -> int | str:
    if key == "base_mac_address" and not re.fullmatch(
        r"[\da-fA-F]{2}(?: [\da-fA-F]{2}){5}", value
    ):
        raise ValueError(f"Invalid base MAC address: {line}")
    if key.endswith("_watts"):
        match = re.fullmatch(r"(\d+) Watts", value)
        if not match:
            raise ValueError(f"Invalid power: {line}")
        return int(match[1])
    if key in {"controller_type", "eeprom_version", "mac_address_block_size"}:
        if not value.isdecimal():
            raise ValueError(f"Invalid IDPROM number: {line}")
        return int(value)
    return value


def read_idprom(lines: list[str]) -> Idprom:
    """Join byte continuations and retain every repeated EEPROM record."""
    result: dict = {}
    seen: set[str] = set()
    for key, value, line in _records(lines):
        repeated = key in {"deviation_numbers", "environment_monitor_data"}
        if key in seen and not repeated:
            raise ValueError(f"Duplicate IDPROM field: {line}")
        seen.add(key)
        if not reported(
            value.removesuffix(" Watts") if key.endswith("_watts") else value
        ) or (key == "clei_code" and value == "TBD"):
            continue
        if repeated:
            result.setdefault(key, []).append(value)
        else:
            result[key] = _scalar(key, value, line)
    if not result:
        raise ValueError("No IDPROM data")
    return cast(Idprom, result)


PowerSupply = Annotated[str, SchemaDoc("Power supply number.")]
FanTray = Annotated[str, SchemaDoc("Fan tray number.")]


class Components(TypedDict, total=False):
    """IDPROM entries by component type and number."""

    midplane: Idprom
    fan_tray: Idprom
    supervisors: dict[ModuleNumber, Idprom]
    modules: dict[ModuleNumber, Idprom]
    power_supplies: dict[PowerSupply, Idprom]
    fan_trays: dict[FanTray, Idprom]


def read_components(lines: list[str]) -> Components:
    """Group IDPROMs by printed component type and number."""
    result: dict = {}
    names = {
        "Module": "modules",
        "Power Supply": "power_supplies",
        "Fantray": "fan_trays",
        "Supervisor": "supervisors",
        "Fan Tray": "fan_tray",
        "Midplane": "midplane",
    }
    for header, body in blocks(
        lines,
        r"(?:(Module|Power Supply|Fantray|Supervisor) (\d+)|"
        r"(Midplane|Fan Tray)) Idprom:",
    ):
        key = names[header[1] or header[3]]
        if header[2]:
            add(result.setdefault(key, {}), header[2], read_idprom(body), header[0])
        else:
            add(result, key, read_idprom(body), header[0])
    if not result:
        raise ValueError("Missing component IDPROMs")
    return cast(Components, result)
