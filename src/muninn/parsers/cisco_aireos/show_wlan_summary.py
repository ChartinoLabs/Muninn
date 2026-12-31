"""Parse 'show wlan summary' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    WlanId,
    aligned,
    cells,
    heading,
    interface,
    lines,
    match,
    put,
    settings,
    split_at,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_wlan_summary import (
        ShowWlanSummaryResultWithNulls,
    )


class Wlan(TypedDict, total=False):
    """WLAN identity, status, and interface."""

    profile_name: str
    ssid: str
    status: str
    interface_name: str
    pmipv6_mobility: str


class ShowWlanSummaryResult(TypedDict):
    """WLANs by ID and reported total."""

    number_of_wlans: NotRequired[int]
    wlans: dict[WlanId, Wlan]


_HEADER = "WLAN ID WLAN Profile Name / SSID Status Interface Name"


def _unwrap(rows: list[str], status: int) -> list[str]:
    """Join a long profile and SSID to the remaining columns on the next line."""
    result: list[str] = []
    for row in rows:
        if (
            result
            and not row[:status].strip()
            and re.fullmatch(r"\d+\s+.+?\s+/\s+\S+(?: \S+)*", result[-1].strip())
        ):
            result[-1] = result[-1].ljust(status - 2) + "  " + row[status:]
        else:
            result.append(row)
    return result


@register(OS.CISCO_AIREOS, "show wlan sum")
@register(OS.CISCO_AIREOS, "show wlan summary")
class ShowWlanSummaryParser(
    BaseParser[ShowWlanSummaryResult, "ShowWlanSummaryResultWithNulls"]
):
    """Parse 'show wlan summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWlanSummaryResult:
        """Separate the profile name and SSID in each WLAN row."""
        before, rows = split_at(lines(output), "WLAN ID")
        result = settings(before, {"Number of WLANs": ("number_of_wlans", int)})
        header = _HEADER
        pattern = r"(\d+)\s+(.+?)\s+/\s+(.*\S)\s{2,}(\S+(?: \S+)*)\s{2,}(\S+(?: \S+)*)"
        columns: list[Field] = [
            "profile_name",
            "ssid",
            "status",
            ("interface_name", interface),
        ]
        if heading(rows[0]).endswith("PMIPv6 Mobility"):
            header += " PMIPv6 Mobility"
            pattern += r"\s{2,}(\S+(?: \S+)*)"
            columns.append("pmipv6_mobility")
        wlans: dict[str, Wlan] = {}
        data = table(rows, header, empty=result.get("number_of_wlans") == 0)
        starts = [part.start() for part in re.finditer("-+", rows[1])]
        if len(starts) != len(columns):
            raise ValueError(f"Invalid WLAN divider: {rows[1]}")
        for row in _unwrap(data, starts[2]):
            parts = aligned(row, starts)
            if parts and not any("  " in p for p in parts[2:]):
                names = re.fullmatch(r"(.+?)\s+/\s+(.+)", parts[1])
                if not names or not parts[0].isdecimal():
                    raise ValueError(f"Invalid WLAN: {row}")
                key, values = parts[0], (*names.groups(), *parts[2:])
            else:
                entry = match(pattern, row)
                key, values = entry[1], entry.groups()[1:]
            put(wlans, key, cast(Wlan, cells(row, columns, values)), row)
        result["wlans"] = wlans
        return cast(ShowWlanSummaryResult, result)
