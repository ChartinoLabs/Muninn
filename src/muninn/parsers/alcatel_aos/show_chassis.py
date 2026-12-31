"""Parse Alcatel-Lucent AOS 'show chassis' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    blocks,
    details,
    insert,
    lines,
    reported,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_chassis import ShowChassisResultWithNulls


ChassisId = Annotated[str, SchemaDoc("Chassis number.")]


class Chassis(TypedDict, total=False):
    """Identification and operating state of one chassis."""

    role: str
    model_name: str
    module_type: str
    description: str
    part_number: str
    hardware_revision: str
    serial_number: str
    manufacture_date: str
    admin_status: str
    operational_status: str
    number_of_resets: int
    mac_address: str


class ShowChassisResult(TypedDict):
    """Chassis inventory by chassis number."""

    chassis: dict[ChassisId, Chassis]


_HEADER = re.compile(r"Chassis\s+(\d+)|Local Chassis ID\s+(\d+)\s+\((.+)\)")
_FIELDS = {
    "Model Name": "model_name",
    "Module Type": "module_type",
    "Description": "description",
    "Part Number": "part_number",
    "Hardware Revision": "hardware_revision",
    "Serial Number": "serial_number",
    "Manufacture Date": "manufacture_date",
    "Admin Status": "admin_status",
    "Operational Status": "operational_status",
    "Number Of Resets": "number_of_resets",
    "MAC Address": "mac_address",
}


@register(OS.ALCATEL_AOS, "show chassis")
class ShowChassisParser(BaseParser[ShowChassisResult, "ShowChassisResultWithNulls"]):
    """Parse 'show chassis'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisResult:
        """Parse the output of 'show chassis'."""
        result = ShowChassisResult(chassis={})
        for header, rows in blocks(lines(output, cls.command), _HEADER):
            fields = details(rows, _FIELDS, numbers=("number_of_resets",))
            if not fields:
                raise ValueError(f"Missing chassis details: {header[0]}")
            if header[3] and reported(header[3]):
                fields["role"] = header[3]
            insert(
                result["chassis"],
                header[1] or header[2],
                cast(Chassis, fields),
                header[0],
            )
        return result
