"""Parse IOS-XR admin show diag chassis."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_diag_chassis import ResultWithNulls


RackId = Annotated[str, SchemaDoc("Rack number from the chassis heading.")]


class Board(TypedDict, total=False):
    """Main board and printed assembly revision."""

    board_type: str
    part_number: str
    revision: str
    dev: str
    serial_number: str


class Assembly(TypedDict, total=False):
    """Fields in the top assembly block."""

    serial_number: str
    part_number: str
    part_revision: str
    hardware_version: str
    mfg_deviation: str
    mfg_bits: str


class Chassis(TypedDict, total=False):
    """Rack inventory, board identifiers, and IDPROM details."""

    name: str
    diag_information_for: str
    idprom: str
    rack_number: str
    pid: str
    vid: str
    serial_number: str
    description: str
    clei: str
    eci: str
    main: Board
    pca_number: str
    pca_revision: str
    top_assembly_number: str
    top_assembly_revision: str
    controller_family: str
    controller_type: str
    chassis_serial_number: str
    pcb_serial_number: str
    part_number: str
    part_revision: str
    hardware_version: str
    capabilities: str
    top_assembly: Assembly


class Result(TypedDict):
    """Chassis diagnostics by rack."""

    racks: dict[RackId, Chassis]


_PART = {
    "Serial Number": "serial_number",
    "Part Number": "part_number",
    "Part Revision": "part_revision",
    "H/W Version": "hardware_version",
}
_ASSEMBLY = {**_PART, "Mfg Deviation": "mfg_deviation", "Mfg Bits": "mfg_bits"}
_CHASSIS = {
    **_PART,
    "RACK NUM": "rack_number",
    "S/N": "serial_number",
    "PID": "pid",
    "Product ID": "pid",
    "VID": "vid",
    "Version Identifier": "vid",
    "Desc": "description",
    "UDI Description": "description",
    "CLEI": "clei",
    "CLEI Code": "clei",
    "ECI": "eci",
    "Top Assy. Number": "top_assembly_number",
    "Top Assy. Part Number": "top_assembly_number",
    "Top Assy. Revision": "top_assembly_revision",
    "Controller Family": "controller_family",
    "Controller Type": "controller_type",
    "Chassis Serial Number": "chassis_serial_number",
    "PCB Serial Number": "pcb_serial_number",
    "PCA Number": "pca_number",
    "Capabilities": "capabilities",
}


def _fields(
    lines: Lines, labels: dict[str, str], existing: Chassis | None = None
) -> dict[str, str]:
    fields: dict[str, str] = {}
    seen = set(existing or {})
    while lines.line:
        label, colon, value = lines.line.partition(":")
        key = labels.get(label.strip())
        if not key or not colon:
            break
        if key in seen:
            raise ValueError(f"Duplicate {key} in {lines.line}")
        seen.add(key)
        if populated(value.strip()):
            fields[key] = value.strip()
        lines.require(".+")
    return fields


def _boards(lines: Lines, chassis: Chassis) -> None:
    board = lines.require(r"MAIN:\s+board type (.+)")
    main = chassis["main"] = Board()
    if populated(board[1]):
        main["board_type"] = board[1]
    if part := lines.take(r"([^:]+) rev (.+)"):
        if populated(part[1]):
            main["part_number"] = part[1]
        if populated(part[2]):
            main["revision"] = part[2]
    if (dev := lines.take(r"dev (.+)")) and populated(dev[1]):
        main["dev"] = dev[1]
    if (serial := lines.take(r"S/N (.+)")) and populated(serial[1]):
        main["serial_number"] = serial[1]
    if pca := lines.take(r"PCA:\s+(.+) rev (.+)"):
        if populated(pca[1]):
            chassis["pca_number"] = pca[1]
        if populated(pca[2]):
            chassis["pca_revision"] = pca[2]


def _heading(lines: Lines) -> tuple[str, Chassis]:
    if diag := lines.take(r"Diag Information For\s*:\s*(\d*)"):
        # Some captures wrap the diagnostic location onto the rack line.
        rack = lines.require(r"(?:(\d+) )?Rack (\d+)-((?:Chassis )?IDPROM) Info")
        location = diag[1] or rack[1]
        if not location or (diag[1] and rack[1]):
            raise ValueError(rack[0])
        return rack[2], Chassis(diag_information_for=location, idprom=rack[3])
    header = lines.require(r"Rack (\d+) - (.+)")
    return header[1], Chassis(name=header[2])


@register(OS.CISCO_IOSXR, "admin show diag chassis")
class AdminShowDiagChassisParser(BaseParser[Result, "ResultWithNulls"]):
    """Read admin show diag chassis output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        output = re.sub(
            r"\A\s*(?:\S+#\s*)?admin show diag chassis\s*(?=\n|$)", "", output
        )
        lines = Lines(output)
        result = Result(racks={})
        while lines.line:
            header = lines.line
            rack, chassis = _heading(lines)
            check_new(result["racks"], rack, header)
            if lines.line.startswith("MAIN:"):
                _boards(lines, chassis)
            fields = _fields(lines, _CHASSIS, chassis)
            if not fields:
                raise ValueError(lines.line or header)
            chassis.update(cast(Chassis, fields))
            if lines.take("Top Assembly Block:"):
                assembly = _fields(lines, _ASSEMBLY)
                if not assembly:
                    raise ValueError(lines.line or "Missing top assembly fields")
                chassis["top_assembly"] = cast(Assembly, assembly)
            result["racks"][rack] = chassis
        if not result["racks"]:
            raise ValueError("Missing chassis diagnostics")
        return result
