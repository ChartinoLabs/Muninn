"""Parse 'show ap summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    ApName,
    Field,
    cells,
    heading,
    lines,
    match,
    number_or_text,
    put,
    settings,
    split_at,
    table,
)
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_ap_summary import ShowApSummaryResultWithNulls


class AccessPoint(TypedDict, total=False):
    """Access point identifiers, location, and registration details."""

    slots: int
    ap_model: str
    ethernet_mac: str
    location: str
    port: int | str
    country: str
    priority: int
    ip_address: str
    clients: int
    dse_location: str


class ShowApSummaryResult(TypedDict):
    """Global AP settings and APs by name."""

    number_of_aps: NotRequired[int]
    global_ap_user_name: NotRequired[str]
    global_ap_dot1x_user_name: NotRequired[str]
    global_ap_dot1x_eap_method: NotRequired[str]
    aps: dict[ApName, AccessPoint]


_LABELS: dict[str, Field] = {
    "Number of APs": ("number_of_aps", int),
    "Global AP User Name": "global_ap_user_name",
    "Global AP Dot1x User Name": "global_ap_dot1x_user_name",
    "Global AP Dot1x EAP Method": "global_ap_dot1x_eap_method",
}
_HEADER = "AP Name Slots AP Model Ethernet MAC Location "
_PREFIX = rf"(\S+)\s+(\S+)\s+(\S+)\s+({MAC_ADDRESS_COLON}|--?|N/A)\s+(?:(.+?)\s+)?"


@register(OS.CISCO_AIREOS, "show ap summary")
class ShowApSummaryParser(
    BaseParser[ShowApSummaryResult, "ShowApSummaryResultWithNulls"]
):
    """Parse 'show ap summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApSummaryResult:
        """Identify the controller layout from the AP table heading."""
        before, rows = split_at(lines(output), "AP Name")
        result = settings(before, _LABELS)
        columns: list[Field] = [("slots", int), "ap_model", "ethernet_mac", "location"]
        if heading(rows[0]).endswith("Priority"):
            header = _HEADER + "Port Country Priority"
            pattern = _PREFIX + r"(\S+)\s+(\S+)\s+(\S+)"
            columns.extend([("port", number_or_text), "country", ("priority", int)])
        else:
            header = _HEADER + "Country IP Address Clients DSE Location"
            pattern = _PREFIX + r"(\S+)\s+(\S+)\s+(\S+)\s+(\[[^]]+\]|--?|N/A)"
            columns.extend(["country", "ip_address", ("clients", int), "dse_location"])
        aps: dict[str, AccessPoint] = {}
        for row in table(
            rows, header, wrap_names=True, empty=result.get("number_of_aps") == 0
        ):
            entry = match(pattern, row, divider=rows[1])
            put(
                aps,
                entry[1],
                cast(AccessPoint, cells(row, columns, entry.groups()[1:])),
                row,
            )
        result["aps"] = aps
        return cast(ShowApSummaryResult, result)
