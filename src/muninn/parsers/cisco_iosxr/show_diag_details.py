"""IOS-XR IDPROM information and module hardware revisions."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    NodeLocation,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields, placeholder
from ._igp_lines import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_diag_details import ResultWithNulls

PromName = Annotated[str, SchemaDoc("IDPROM name after the rack, slot, or interface.")]
BlockName = Annotated[str, SchemaDoc("EEPROM block heading.")]
Component = Annotated[str, SchemaDoc("Board hardware component or partition.")]
Number = Annotated[str, SchemaDoc("Index printed after the field name.")]
Property = Annotated[str, SchemaDoc("Hardware property label in the EEPROM block.")]


class Info(TypedDict, total=False):
    """Identification and manufacturing fields. Revisions retain leading zeroes."""

    controller_family: str
    controller_type: str
    pid: str
    version_identifier: str
    udi_name: str
    udi_description: str
    chassis_serial_number: str
    top_assy_part_number: str
    top_assy_revision: str
    pcb_serial_number: str
    pca_number: str
    pca_revision: str
    clei_code: str
    eci_number: list[str]
    deviation_numbers: dict[Number, str]
    manufacturing_test_data: str
    field_diagnostics_data: str
    environment_monitor_data: str
    calibration_data: str
    chassis_mac_address: str
    mac_address_block_size: int
    hardware_revision: str
    device_values: str
    numbered_device_values: dict[Number, str]
    idprom_format_revision: str
    asset_id: str
    asset_alias: str
    base_mac_address: str
    power_supply_type: str
    maximum_power_consumption_watts: int
    vendor_id: str
    mainboard_serial_number: str
    capabilities: str
    envmon_information: list[str]
    rma_test_history: str
    rma_number: str
    rma_history: str


class Block(TypedDict, total=False):
    """Properties of one EEPROM block, which vary by hardware type."""

    properties: dict[Property, str | int]
    sensors: dict[Number, list[int]]
    power_consumption_watts: int
    max_connector_power_watts: int


class Idprom(TypedDict, total=False):
    """A single board, chassis, or transceiver IDPROM."""

    description: str
    info: Info
    blocks: dict[BlockName, Block]


class Module(TypedDict, total=False):
    """ASR module identification and board component versions."""

    description: str
    main_board_type: str
    serial_number: str
    top_assy_number: str
    main_part_number: str
    main_revision: str
    dev: str
    pca: str
    pca_revision: str
    vid: str
    fpd_software_revision: dict[Component, str]
    pid: str
    hwrev_udi_vid: str
    chip_hwrev: str
    new_deviation_number: str
    clei: str
    board_state: str
    motherboard: str
    processor_version: str
    processor_revision: str
    power: str
    monlib: str
    rommon: str
    cpu0: str
    hardware_revisions: dict[Component, str]


class Result(TypedDict, total=False):
    """Diagnostics keyed by printed location and IDPROM name or module."""

    idproms: dict[NodeLocation, dict[PromName, Idprom]]
    modules: dict[NodeLocation, Module]


_INFO_FIELDS = {
    "Controller Family": "controller_family",
    "Controller Type": "controller_type",
    "PID": "pid",
    "Version Identifier": "version_identifier",
    "UDI Name": "udi_name",
    "UDI Description": "udi_description",
    "Chassis Serial Number": "chassis_serial_number",
    "Top Assy. Part Number": "top_assy_part_number",
    "Top Assy. Revision": "top_assy_revision",
    "PCB Serial Number": "pcb_serial_number",
    "PCA Number": "pca_number",
    "PCA Revision": "pca_revision",
    "CLEI Code": "clei_code",
    "ECI Number": "eci_number",
    "Manufacturing Test Data": "manufacturing_test_data",
    "Field Diagnostics Data": "field_diagnostics_data",
    "Environment Monitor Data": "environment_monitor_data",
    "Calibration Data": "calibration_data",
    "Chassis MAC Address": "chassis_mac_address",
    "Hardware Revision": "hardware_revision",
    "Device values": "device_values",
    "IDPROM Format Revision": "idprom_format_revision",
    "Asset ID": "asset_id",
    "Asset Alias": "asset_alias",
    "Base MAC Address": "base_mac_address",
    "Power Supply Type": "power_supply_type",
    "Vendor ID": "vendor_id",
    "Mainboard Serial Number": "mainboard_serial_number",
    "Capabilities": "capabilities",
    "ENVMON Information": "envmon_information",
    "RMA Test History": "rma_test_history",
    "RMA Number": "rma_number",
    "RMA History": "rma_history",
}

_BLOCK_NUMBERS = {
    "Block Length",
    "Block Count",
    "EEPROM Size",
    "Number of MACs",
    "Number of EOBC links",
    "Number of EPLD",
    "SRAM size",
    "Cooling Requirement",
    "Ambient Temperature",
    "Number of Valid Sensors",
    "Cooling Coefficient",
    "Current 110v",
    "Current 220v",
    "Cooling Capacity",
}
_BLOCK_TEXT = {
    "Block Signature",
    "Block Version",
    "Block Checksum",
    "FRU Major Type",
    "FRU Minor Type",
    "OEM String",
    "Product ID",
    "Serial Number",
    "Part Number",
    "Part Revision",
    "Mfg Deviation",
    "H/W Version",
    "Mfg Bits",
    "Engineer Use",
    "snmpOID",
    "RMA Code",
    "CLEI Code",
    "VID",
    "Feature Bits",
    "HW Changes Bits",
    "Card Index",
    "MAC Addresses",
    "EPLD A",
    "EPLD B",
    "Port Type-Num",
    "Stackmib OID",
    "OEM Enterprise",
    "OEM MIB Offset",
}


def _property(block: Block, label: str, value: str, line: str) -> None:
    if not value or placeholder(value) or value in {"TBD", "NA"}:
        if label not in _BLOCK_NUMBERS | _BLOCK_TEXT and not re.fullmatch(
            r"(?:Max Float )?Current mode\d+|Power Consump|(?i:Max) Connector Power",
            label,
        ):
            raise ValueError(line)
        return
    props = block.setdefault("properties", {})
    check_new(props, label, line)
    if label in _BLOCK_NUMBERS or re.fullmatch(
        r"(?:Max Float )?Current mode\d+", label
    ):
        if not re.fullmatch(r"-?\d+", value):
            raise ValueError(line)
        props[label] = int(value)
    elif label in _BLOCK_TEXT:
        props[label] = value
    else:
        raise ValueError(line)


def _block(lines: Lines) -> Block:
    block: Block = {}
    while lines.indent:
        row = lines.require(r"([^:]+?)\s*:\s*(.*)")
        if m := re.fullmatch(r"Sensor #(\d+)", row[1]):
            if not row[2] or placeholder(row[2]):
                continue
            sensors = block.setdefault("sensors", {})
            check_new(sensors, m[1], row[0])
            if not re.fullmatch(r"-?\d+,-?\d+", row[2]):
                raise ValueError(row[0])
            sensors[m[1]] = [int(x) for x in row[2].split(",")]
        elif not fields(
            block,
            row[0],
            (
                r"Power Consump\s*:\s*(?P<n_power_consumption_watts>\S+) W",
                r"(?i:Max) Connector Power\s*:\s*"
                r"(?P<n_max_connector_power_watts>\S+) W",
            ),
        ):
            _property(block, row[1], row[2], row[0])
    return block


def _envmon_record(value: str, lines: Lines) -> str:
    while extra := lines.take(r"\d+(?:\s+\d+)+"):
        value += " " + extra[0]
    if lines.indent and (tail := lines.take(r"[0-9]{1,3}")):
        if int(tail[0]) > 255:
            raise ValueError(tail[0])
        value += " " + tail[0]
    return value


def _info_value(info: Info, row: re.Match[str], lines: Lines) -> None:
    label, value = row.groups()
    if m := re.fullmatch(r"(Deviation Number|Device values) #\s*(\d+)", label):
        if not value or placeholder(value):
            return
        table = (
            info.setdefault("deviation_numbers", {})
            if m[1] == "Deviation Number"
            else info.setdefault("numbered_device_values", {})
        )
        check_new(table, m[2], row[0])
        table[m[2]] = value
    elif label in _INFO_FIELDS:
        # Optical modules can repeat the ECI label with an empty value.
        if not value or placeholder(value):
            return
        key = _INFO_FIELDS[label]
        if key == "envmon_information":
            info.setdefault("envmon_information", []).append(
                _envmon_record(value, lines)
            )
        elif key == "eci_number":
            info.setdefault("eci_number", []).append(value)
        else:
            check_new(info, key, row[0])
            cast(dict[str, object], info)[key] = value
    elif not fields(
        info,
        row[0],
        (
            r"MAC Addr\. Block Size\s*:\s*(?P<n_mac_address_block_size>.*)",
            r"Power Consumption\s*:\s*(?P<n_maximum_power_consumption_watts>\S*)"
            r"(?: Watts \(Maximum\))?",
        ),
    ):
        raise ValueError(row[0])


def _idprom(lines: Lines, description: str) -> Idprom:
    prom: Idprom = {}
    if not placeholder(description):
        prom["description"] = description
    lines.take("Info:?")
    info: Info = {}
    while lines.indent:
        row = lines.require(r"([^:]+?)\s*:\s*(.*)")
        _info_value(info, row, lines)
    if info:
        prom["info"] = info
    while header := lines.take(r"([A-Za-z ]+ Blocks?):"):
        blocks = prom.setdefault("blocks", {})
        check_new(blocks, header[1], header[0])
        blocks[header[1]] = _block(lines)
    if not info and "blocks" not in prom:
        raise ValueError(lines.line or "Missing IDPROM information")
    return prom


_MODULE_FIELDS = (
    r"MAIN:\s+board type (?P<main_board_type>\S+)",
    r"(?P<main_part_number>\d+-\d+-\d+) rev (?P<main_revision>\S+)",
    rf"dev (?P<dev>{NUMBER})",
    r"S/N:?\s+(?P<serial_number>\S+)",
    r"Top Assy\. Number:\s+(?P<top_assy_number>\S+)",
    r"PCA:\s+(?P<pca>\S+)(?: rev (?P<pca_revision>\S+))?",
    r"VID:\s+(?P<vid>\S+)",
    r"PID:\s+(?P<pid>\S+)",
    r"HwRev \(UDI_VID\):\s+(?P<hwrev_udi_vid>\S+)",
    r"Chip HwRev:\s+(?P<chip_hwrev>.+)",
    r"New Deviation Number:\s+(?P<new_deviation_number>\S+)",
    r"CLEI:\s*(?P<clei>\S*)",
    r"Board State\s*:\s+(?P<board_state>.+)",
    r"PLD:\s+Motherboard: (?P<motherboard>\S+), Processor version: "
    r"(?P<processor_version>\S+) \(rev: (?P<processor_revision>[^)]+)\), "
    r"Power: (?P<power>.+)",
    r"MONLIB:(?:\s+(?P<monlib>.+))?",
    r"ROMMON:\s+(?P<rommon>.+?),?",
    r"CPU0:\s+(?P<cpu0>.+)",
)


def _module(lines: Lines, description: str) -> Module:
    entry = Module(description=description)
    while fields(entry, lines.line, _MODULE_FIELDS):
        lines.require(".+")
    if lines.take("Board FPGA/CPLD/ASIC Hardware Revision:"):
        while lines.indent:
            m = lines.require(r"([^:]+?)\s*:\s*(.*)")
            if (
                not m[2]
                or placeholder(m[2])
                or re.fullmatch(r"\(HwRev\)\s+\(FwRev\)\s+\(SwRev\)", m[2])
            ):
                continue
            revisions = entry.setdefault("hardware_revisions", {})
            check_new(revisions, m[1], m[0])
            revisions[m[1]] = m[2]
    if lines.take("FPD Software Revision:"):
        entry["fpd_software_revision"] = {}
    return entry


@register(OS.CISCO_IOSXR, "show diag details")
class ShowDiagDetailsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read IDPROM information and module hardware revisions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result: Result = {}
        while lines.line:
            if module := (
                lines.take(r"NODE module (\S+)\s+(.+)")
                or lines.take(r"MPA (\S+)\s+: (.+)")
            ):
                modules = result.setdefault("modules", {})
                check_new(modules, module[1], module[0])
                modules[module[1]] = _module(lines, module[2])
            else:
                m = lines.require(r"(Rack \d+|[\w/]+)-((?:.+?[ -])?IDPROM\d*) - (.+)")
                location = m[1]
                if re.match(r"[A-Za-z]+\d", location):
                    location = canonical_interface_name(location, os=OS.CISCO_IOSXR)
                proms = result.setdefault("idproms", {}).setdefault(location, {})
                check_new(proms, m[2], m[0])
                proms[m[2]] = _idprom(lines, m[3])
        if not result:
            raise ValueError("Missing diagnostics")
        return result
