"""Parser for 'show chassis pic fpc-slot <fpc-slot> pic-slot <pic-slot>' on Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import PortId
from muninn.tags import ParserTag

from ._chassis import PLACEHOLDER, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_pic import (
        ShowChassisPicResultWithNulls,
    )


class PicPort(TypedDict):
    """Cable and transceiver data for a PIC port."""

    cable_type: NotRequired[str]
    fiber_type: NotRequired[str]
    xcvr_vendor: NotRequired[str]
    xcvr_vendor_part_number: NotRequired[str]
    wavelength_nm: NotRequired[int]
    xcvr_firmware: NotRequired[str]


class ShowChassisPicResult(TypedDict):
    """Information about the requested FPC and PIC slot."""

    fpc_slot: str
    pic_slot: str
    type: NotRequired[str]
    state: NotRequired[str]
    pic_version: NotRequired[str]
    uptime: NotRequired[str]
    ports: NotRequired[dict[PortId, PicPort]]


_FIELDS = {
    "Type": "type",
    "State": "state",
    "PIC version": "pic_version",
    "Uptime": "uptime",
}
_COLUMNS = {
    "cable_type": (7, 25),
    "fiber_type": (25, 31),
    "xcvr_vendor": (31, 50),
    "xcvr_vendor_part_number": (50, 68),
}


def _ports(rows: list[str]) -> dict[str, PicPort]:
    ports: dict[str, PicPort] = {}
    for row in rows:
        if " ".join(row.split()) in {
            "Fiber Xcvr vendor Wave- Xcvr",
            "Port Cable type type Xcvr vendor part number length Firmware",
        }:
            continue
        port = row[:7].strip()
        if not port.isdigit() or len(row) <= 7:
            raise ValueError(f"Invalid PIC port: {row}")
        check_new(ports, port, row)
        fields = {
            key: value
            for key, (start, end) in _COLUMNS.items()
            if present(value := row[start:end].strip())
        }
        entry = ports[port] = cast(PicPort, fields)
        firmware = row[77:].strip()
        if row[68:77].strip():
            # Short placeholders can move firmware left of its usual offset.
            match = re.fullmatch(
                rf"(?:(\d+) nm|{PLACEHOLDER}(?: nm)?)(?:\s+(.+))?", row[68:].strip()
            )
            if not match:
                raise ValueError(f"Invalid wavelength: {row}")
            if match[1]:
                entry["wavelength_nm"] = int(match[1])
            firmware = match[2] or ""
        if present(firmware):
            entry["xcvr_firmware"] = firmware
    return ports


@register(
    OS.JUNIPER_JUNOS,
    r"show chassis pic fpc-slot (?P<fpc_slot>\d+) pic-slot (?P<pic_slot>\d+)",
    doc_template="show chassis pic fpc-slot <fpc-slot> pic-slot <pic-slot>",
)
class ShowChassisPicParser(
    BaseParser[ShowChassisPicResult, "ShowChassisPicResultWithNulls"]
):
    """Parse 'show chassis pic fpc-slot <fpc-slot> pic-slot <pic-slot>' on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisPicResult:
        """Parse the CLI output."""
        rows = lines(output, r"show chassis pic fpc-slot \d+ pic-slot \d+")
        if not rows or not (
            match := re.fullmatch(
                r"FPC slot (\d+), PIC slot (\d+) information:", rows[0]
            )
        ):
            raise ValueError("Missing FPC and PIC slot information")
        data: dict[str, object] = {"fpc_slot": match[1], "pic_slot": match[2]}
        for i, row in enumerate(rows[1:], 1):
            if row.strip() == "PIC port information:":
                data["ports"] = _ports(rows[i + 1 :])
                break
            parts = re.split(r"\s{2,}|\t+", row.strip(), maxsplit=1)
            if len(parts) != 2 or parts[0] not in _FIELDS:
                raise ValueError(f"Invalid PIC information: {row}")
            key = _FIELDS[parts[0]]
            check_new(data, key, row)
            if present(parts[1]):
                data[key] = parts[1]
        if len(data) == 2:
            raise ValueError("No PIC information")
        return cast(ShowChassisPicResult, data)
