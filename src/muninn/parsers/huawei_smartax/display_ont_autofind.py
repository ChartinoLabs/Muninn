"""Parse Huawei SmartAX display ont autofind output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    FSP,
    Location,
    blocks,
    fields,
    insert,
    lines,
    match,
    port,
    present,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_autofind import (
        DisplayOntAutofindResultWithNulls,
    )

SerialNumber = Annotated[
    str, SchemaDoc("ONT serial number before the parenthesized form.")
]


class Discovery(TypedDict, total=False):
    """Identification and authentication data for a discovered ONT."""

    number: int
    password: str
    loid: str
    checkcode: str
    vendor_id: str
    version: str
    software_version: str
    equipment_id: str
    customized_info: str
    mac: str
    equipment_sn: str
    autofind_time: str
    multi_channel: str
    sn_alias: str


_DISCOVERY_LABELS = {
    **{label: label.lower() for label in ("Number", "Password", "Loid", "Checkcode")},
    "VendorID": "vendor_id",
    "Ont Version": "version",
    "Ont SoftwareVersion": "software_version",
    "Ont EquipmentID": "equipment_id",
    "Ont Customized Info": "customized_info",
    "Ont MAC": "mac",
    "Ont Equipment SN": "equipment_sn",
    "Ont autofind time": "autofind_time",
    "Multi channel": "multi_channel",
}


class DisplayOntAutofindResult(TypedDict):
    """Discovered ONTs by port and serial number."""

    ports: dict[Location, dict[SerialNumber, Discovery]]


@register(OS.HUAWEI_SMARTAX, "display ont autofind")
class DisplayOntAutofindParser(
    BaseParser[DisplayOntAutofindResult, "DisplayOntAutofindResultWithNulls"]
):
    """Parse display ont autofind."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> DisplayOntAutofindResult:
        """Read the reported ont autofind data."""
        result = DisplayOntAutofindResult(ports={})
        for header, rows in blocks(lines(output), r"Number\s*:\s*\d+"):
            if len(rows) < 2:
                raise ValueError(f"Incomplete discovery: {header[0]}")
            location = match(rf"F/S/P\s*:\s*({FSP})", rows[0])[1]
            sn = match(r"Ont SN\s*:\s*(\S+)(?:\s+\((.+)\))?", rows[1])
            data = fields([header[0], *rows[2:]], _DISCOVERY_LABELS, number=int)
            if sn[2] and present(sn[2]):
                data["sn_alias"] = sn[2]
            insert(
                result["ports"].setdefault(port(location), {}),
                sn[1],
                cast(Discovery, data),
                rows[1],
            )
        return result
