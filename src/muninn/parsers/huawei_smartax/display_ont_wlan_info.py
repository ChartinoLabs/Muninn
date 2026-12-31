"""Parse Huawei SmartAX display ont wlan-info output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    Location,
    OntId,
    SsidIndex,
    blocks,
    counts,
    fields,
    insert,
    lines,
    match,
    ont_header,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_wlan_info import (
        DisplayOntWlanInfoResultWithNulls,
    )


class Ssid(TypedDict, total=False):
    """Wireless network and association counts."""

    ssid: str
    wireless_standard: str
    administrative_state: str
    operational_state: str
    maximum_associate_number: int
    current_associate_number: int


_SSID_LABELS = {
    "SSID": "ssid",
    "Wireless Standard": "wireless_standard",
    "Administrative state": "administrative_state",
    "Operational state": "operational_state",
    "Maximum associate number": "maximum_associate_number",
    "Current associate number": "current_associate_number",
}


class Ont(TypedDict):
    """Reported SSID total and wireless networks."""

    total: NotRequired[int]
    ssids: dict[SsidIndex, Ssid]


class DisplayOntWlanInfoResult(TypedDict):
    """Wireless networks per ONT."""

    ports: dict[Location, dict[OntId, Ont]]


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont wlan-info (?P<frame>\d+) (?P<slot>\d+) (?P<port>\d+) (?P<ont>\d+)",
    doc_template="display ont wlan-info <frame> <slot> <port> <ont>",
)
class DisplayOntWlanInfoParser(
    BaseParser[DisplayOntWlanInfoResult, "DisplayOntWlanInfoResultWithNulls"]
):
    """Parse display ont wlan-info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> DisplayOntWlanInfoResult:
        """Read the reported ont wlan info data."""
        rows = lines(output)
        location, ont = ont_header(rows)
        if len(rows) < 3:
            raise ValueError(f"Missing SSID count: {rows}")
        total = match(r"The total number of SSID\s*:\s*(\S+)", rows[2])
        entry = cast(Ont, dict(counts(total[0], total=total[1]), ssids={}))
        for header, body in blocks(rows[3:], r"SSID Index\s*:\s*(\d+)"):
            data = fields(
                body,
                _SSID_LABELS,
                maximum_associate_number=int,
                current_associate_number=int,
            )
            if not data:
                raise ValueError(f"Missing SSID details: {header[0]}")
            insert(entry["ssids"], header[1], cast(Ssid, data), header[0])
        return {"ports": {location: {ont: entry}}}
